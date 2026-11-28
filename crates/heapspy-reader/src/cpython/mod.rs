//! CPython heap walker.
//!
//! 1. [`locate_runtime`] picks the Python module
//!    ([`crate::symbols::find_python_module`], then every other module as a
//!    fallback), resolves `_PyRuntime` with [`MemorySource::find_symbol`], and
//!    reads the version from the exported `Py_Version` constant (or, on 3.13+,
//!    from `_Py_DebugOffsets.version` at the start of the runtime). Free-threaded
//!    and debug builds are refused with [`Error::UnsupportedPython`].
//! 2. [`walk`] picks the offset table for (version, OS) ([`offsets`]) and, on
//!    3.13+, overrides it with the target's own `_Py_DebugOffsets`. It then
//!    walks every interpreter's GC generation lists (including the permanent
//!    generation) to collect the tracked objects, and emits each one with the
//!    edges its `tp_traverse` would visit, labelled per the snapshot format.
//!    Untracked objects reached from them (str, bytes, int, float, and
//!    containers the GC untracked) are emitted once each, without
//!    `GC_TRACKED`. Roots: `sys.modules` entries (`ModuleDict`), builtins and
//!    the sys dict (`Interp`), thread dicts and current exceptions
//!    (`ThreadLocals`), and the locals of every thread's frame chain
//!    (`FrameLocal`).
//!
//! The walker only reads. A bad pointer skips that edge, counts a read error
//! and marks the object `PARTIAL`. A corrupt GC list ends the walk with
//! `truncated` set, never a hang. Objects are streamed into the writer; the
//! walker itself keeps the sorted list of tracked addresses (8 bytes each), the
//! set of emitted untracked addresses, and a type cache.
//!
//! The per-version layouts are documented in `docs/cpython-internals.md`.
//!
//! [`frames`] exposes the subset of those layouts that allocation recorders
//! need to read Python stacks of a running target ([`frames::FrameOffsets`]),
//! with reference readers that work on any [`MemorySource`].

use heapspy_snapshot::{
    EdgeOrigin, ObjectFlags, PythonVersion, RootKind, SnapshotInfo, SnapshotWriter, SourceInfo,
    TypeId, FORMAT_VERSION,
};

use crate::dump::DumpOptions;
use crate::error::{Error, Result};
use crate::source::{MemorySource, MemorySourceExt, Module};
use crate::symbols;

pub mod counters;
pub mod frames;
pub mod offsets;
mod pagecache;
pub mod text;
mod walker;

#[cfg(test)]
mod tests;

pub use frames::{frame_offsets, FrameOffsets};
pub use offsets::Offsets;

/// Where the runtime lives and which version it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeLocation {
    /// The module that exports `_PyRuntime`.
    pub module: Module,
    /// Address of `_PyRuntime`.
    pub runtime_addr: u64,
    pub version: PythonVersion,
    pub free_threaded: bool,
    pub debug_build: bool,
}

/// Counters from one walk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalkStats {
    pub objects: u64,
    pub edges: u64,
    pub roots: u64,
    /// Reads that failed; affected objects carry `ObjectFlags::PARTIAL`.
    pub read_errors: u64,
    /// The walk stopped before visiting everything.
    pub truncated: bool,
}

/// Lowest and highest supported minor versions of CPython 3.
pub const MIN_MINOR: u8 = 12;
pub const MAX_MINOR: u8 = 14;

/// Decode `PY_VERSION_HEX`.
pub fn version_from_hex(hex: u32) -> PythonVersion {
    PythonVersion {
        major: (hex >> 24) as u8,
        minor: (hex >> 16) as u8,
        micro: (hex >> 8) as u8,
        release_level: ((hex >> 4) & 0xf) as u8,
        release_serial: (hex & 0xf) as u8,
    }
}

/// Build flags implied by a module file name: `libpython3.13t.so`,
/// `libpython3.12d.so`, `python313t_d.dll`.
fn name_flags(name: &str) -> (bool, bool) {
    if let Some(d) = symbols::pe::python_dll(name) {
        return (d.free_threaded, d.debug);
    }
    let lower = name.to_ascii_lowercase();
    let stem = lower
        .strip_prefix("libpython3.")
        .or_else(|| lower.strip_prefix("python3."))
        .unwrap_or("");
    let abi: String = stem
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .chars()
        .take_while(|c| *c != '.')
        .collect();
    (abi.contains('t'), abi.contains('d'))
}

/// Find `_PyRuntime` and the CPython version.
pub fn locate_runtime(src: &dyn MemorySource) -> Result<RuntimeLocation> {
    let modules = src.modules()?;
    let first = symbols::find_python_module(&modules).cloned();
    let mut candidates: Vec<Module> = first.iter().cloned().collect();
    candidates.extend(
        modules
            .iter()
            .filter(|m| Some(*m) != first.as_ref())
            .cloned(),
    );

    let mut found = None;
    let mut last_err = None;
    for (i, m) in candidates.iter().enumerate() {
        match src.find_symbol(m, "_PyRuntime") {
            Ok(Some(addr)) => {
                found = Some((m.clone(), addr));
                break;
            }
            Ok(None) => {}
            // Only the preferred module's errors are interesting; the others
            // are often not images at all.
            Err(e) if i == 0 => last_err = Some(e),
            Err(_) => {}
        }
    }
    let Some((module, runtime_addr)) = found else {
        let why = match last_err {
            Some(e) => format!("no _PyRuntime symbol found ({e})"),
            None => "no module exports _PyRuntime".to_string(),
        };
        if symbols::is_windows_launcher(&modules) {
            return Err(Error::NotPython(format!(
                "{why}; {} loads no python3XY.dll, so it is probably a venv launcher: \
                 read the python.exe it started (its child process) instead",
                modules[0].name
            )));
        }
        return Err(Error::NotPython(why));
    };

    // Version: `Py_Version` (3.11+), else `_Py_DebugOffsets.version`.
    let mut hex = match src.find_symbol(&module, "Py_Version") {
        Ok(Some(a)) => src.read_u32(a).ok(),
        _ => None,
    };
    let cookie = src.read_array::<8>(runtime_addr).ok();
    let has_debug_offsets = cookie.as_ref() == Some(offsets::DEBUG_COOKIE);
    if hex.is_none() && has_debug_offsets {
        hex = src.read_u64(runtime_addr + 8).ok().map(|v| v as u32);
    }
    let Some(hex) = hex else {
        return Err(Error::NotPython(format!(
            "found _PyRuntime in {} but could not read the version",
            module.name
        )));
    };
    let version = version_from_hex(hex);

    let (mut free_threaded, mut debug_build) = name_flags(&module.name);
    if has_debug_offsets && version.minor >= 13 {
        // `_Py_DebugOffsets.free_threaded` (uint64 at +16) on 3.13+.
        if let Ok(v) = src.read_u64(runtime_addr + 16) {
            free_threaded |= v == 1;
        }
    }
    if let Ok(Some(_)) = src.find_symbol(&module, "_Py_NegativeRefcount") {
        debug_build = true;
    }

    let loc = RuntimeLocation {
        module,
        runtime_addr,
        version,
        free_threaded,
        debug_build,
    };
    check_supported(&loc)?;
    Ok(loc)
}

fn check_supported(rt: &RuntimeLocation) -> Result<()> {
    let v = rt.version;
    if v.major != 3 || !(MIN_MINOR..=MAX_MINOR).contains(&v.minor) {
        return Err(Error::UnsupportedPython(format!(
            "CPython {v} (supported: 3.{MIN_MINOR} to 3.{MAX_MINOR})"
        )));
    }
    if rt.free_threaded {
        return Err(Error::UnsupportedPython(format!(
            "CPython {v} free-threaded build (only the default GIL build is supported)"
        )));
    }
    if rt.debug_build {
        return Err(Error::UnsupportedPython(format!(
            "CPython {v} debug build (Py_DEBUG changes object layouts)"
        )));
    }
    Ok(())
}

/// [`Session::leaf_token`] of a `str` from its length and state word: the
/// kind, compact and ASCII bits (not the interned bits, which change).
pub fn leaf_token_str(len: u64, state: u32) -> u64 {
    (len << 8) | (state & 0x7c) as u64
}

/// [`Session::leaf_token`] of a `bytes` from its length.
pub fn leaf_token_bytes(len: u64) -> u64 {
    (len << 8) | 1
}

/// The offsets to use for `rt` in `src`: the shipped table, overridden by the
/// target's `_Py_DebugOffsets` on 3.13+.
pub fn offsets_for(src: &dyn MemorySource, rt: &RuntimeLocation) -> Result<Offsets> {
    let os = src.target().os;
    let mut o = Offsets::table(rt.version.minor, os).ok_or_else(|| {
        Error::UnsupportedPython(format!("no offset table for CPython {}", rt.version))
    })?;
    if rt.version.minor >= 13 {
        // A missing cookie means the image is odd, not that the table is
        // wrong; keep the table in that case.
        if let Ok(true) = o.apply_debug_offsets(src, rt.runtime_addr) {
            return Err(Error::UnsupportedPython(format!(
                "CPython {} free-threaded build",
                rt.version
            )));
        }
    }
    Ok(o)
}

/// Walk the heap and stream objects, edges, types and roots into `out`.
pub fn walk(
    src: &dyn MemorySource,
    rt: &RuntimeLocation,
    opts: &DumpOptions,
    out: &mut SnapshotWriter,
) -> Result<WalkStats> {
    check_supported(rt)?;
    if src.target().pointer_size != 8 {
        return Err(Error::Unsupported(format!(
            "{}-byte pointers (only 64-bit targets are supported)",
            src.target().pointer_size
        )));
    }
    let o = offsets_for(src, rt)?;
    let cached = pagecache::PageCache::new(src);
    let stats = walker::Walker::new(&cached, o, opts, out).run(rt.runtime_addr)?;
    Ok(stats)
}

/// One object as a dump would record it, from [`Session::parse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedObject {
    pub addr: u64,
    pub type_id: TypeId,
    pub shallow_size: u64,
    pub flags: ObjectFlags,
    pub refcount: Option<u64>,
    /// Edge targets, in the order a dump lists them.
    pub edges: Vec<u64>,
    /// Every edge was read from a field ([`heapspy_snapshot::EdgeOrigin::Exact`]),
    /// none found by scanning memory: the edges are a function of the
    /// object's bytes alone.
    pub exact: bool,
}

/// A walker kept open across reads of a changing process, for tools that
/// keep their own object graph up to date (the realtime-watch proof of
/// concept). It parses exactly the way [`walk`] does, one object at a time,
/// and leaves the choice of what to read to the caller: it never queues the
/// objects an object points at. Type and name caches persist for the life
/// of the session, so type ids are stable; native heap blocks are not
/// walked. Reads go straight to `src`: put any cache in front of it
/// yourself, and drop it when the target may have changed.
pub struct Session<'w, 'a> {
    w: &'w mut walker::Walker<'a>,
    runtime: u64,
}

impl Session<'_, '_> {
    /// Addresses of all GC-tracked objects (sorted) and whether every GC list
    /// was walked to its end. Also makes them the session's tracked set.
    pub fn gc_tracked(&mut self) -> (Vec<u64>, bool) {
        let (v, complete) = self.w.enumerate_tracked(self.runtime);
        self.w.set_tracked(v.clone());
        (v, complete)
    }

    /// Replace the tracked set (sorted, deduplicated), which only decides
    /// whether a word is taken for an object without checking its header.
    pub fn set_tracked(&mut self, sorted: Vec<u64>) {
        self.w.set_tracked(sorted);
    }

    pub fn tracked(&self) -> &[u64] {
        self.w.tracked()
    }

    /// Note the namespace dict the object at `addr` owns, so that dict's
    /// keys are labelled as identifiers when it is parsed.
    pub fn note_namespace(&mut self, addr: u64) -> Result<()> {
        self.w.note_namespace_of(addr)
    }

    /// Parse the object at `addr`. An untracked object must pass the checks
    /// a dump applies to the targets it reaches; `None` if it does not.
    pub fn parse(&mut self, addr: u64, tracked: bool) -> Result<Option<ParsedObject>> {
        self.parse_checked(addr, tracked, false)
    }

    /// [`Session::parse`], and with `check` a tracked object must pass the
    /// same checks as an untracked one: for an address found through an
    /// edge rather than on a GC list (a static type is not a heap object,
    /// however its neighbouring words look).
    pub fn parse_checked(
        &mut self,
        addr: u64,
        tracked: bool,
        check: bool,
    ) -> Result<Option<ParsedObject>> {
        if !self.w.parse_into_capture(addr, tracked, check)? {
            return Ok(None);
        }
        let c = self.w.take_capture().objects.pop();
        Ok(c.map(|c| ParsedObject {
            addr: c.obj.addr,
            type_id: c.obj.type_id,
            shallow_size: c.obj.shallow_size,
            flags: c.obj.flags,
            refcount: c.obj.refcount,
            exact: c.edges.iter().all(|e| e.origin == EdgeOrigin::Exact),
            edges: c.edges.into_iter().map(|e| e.target).collect(),
        }))
    }

    /// [`Session::parse_checked`] (with `check`) with each edge's label
    /// rendered as a dump shows it (`.attr`, `['key']`, `[3]`, ...).
    pub fn parse_labeled(
        &mut self,
        addr: u64,
        tracked: bool,
    ) -> Result<Option<(ParsedObject, Vec<String>)>> {
        if !self.w.parse_into_capture(addr, tracked, true)? {
            return Ok(None);
        }
        let Some(c) = self.w.take_capture().objects.pop() else {
            return Ok(None);
        };
        let labels = c
            .edges
            .iter()
            .map(|e| self.w.render_label(e.label))
            .collect();
        Ok(Some((
            ParsedObject {
                addr: c.obj.addr,
                type_id: c.obj.type_id,
                shallow_size: c.obj.shallow_size,
                flags: c.obj.flags,
                refcount: c.obj.refcount,
                exact: c.edges.iter().all(|e| e.origin == EdgeOrigin::Exact),
                edges: c.edges.into_iter().map(|e| e.target).collect(),
            },
            labels,
        )))
    }

    /// Text of the str object at `addr`, at most `max` characters.
    pub fn str_text(&self, addr: u64, max: usize) -> Option<String> {
        self.w.str_text(addr, max)
    }

    /// The roots a dump records: `(address, kind, label)`.
    pub fn roots(&mut self) -> Result<Vec<(u64, RootKind, String)>> {
        self.w.roots_into_capture(self.runtime)?;
        Ok(self.w.take_capture().roots)
    }

    /// The str key under which the dict at `dict` holds `value`, if any.
    pub fn dict_key_for(&self, dict: u64, value: u64) -> Option<String> {
        self.w.dict_key_for(dict, value)
    }

    /// This session's id for the type object at `type_addr` (reading and
    /// registering the type if it is new). Ids differ between sessions;
    /// this maps another session's results by type address.
    pub fn type_id(&mut self, type_addr: u64) -> Result<TypeId> {
        self.w.type_id_of(type_addr)
    }

    /// For an object that can never change once built and has no edges
    /// (an exact compact-ASCII `str`, an exact `bytes`): a token of what
    /// fixes its size, so a tool that stops watching such an object can
    /// tell later whether the same address still holds the same one (see
    /// [`leaf_token_str`], [`leaf_token_bytes`]). `None` for anything else.
    pub fn leaf_token(&mut self, addr: u64, type_addr: u64) -> Option<u64> {
        self.w.leaf_token(addr, type_addr)
    }

    /// Whether objects of the type at `type_addr` are GC-aware.
    pub fn is_gc_type(&mut self, type_addr: u64) -> Result<bool> {
        self.w.is_gc_type(type_addr)
    }

    /// Display names of all types met so far.
    pub fn type_names(&self) -> Vec<(TypeId, String)> {
        self.w.type_names()
    }

    /// Reads that failed so far.
    pub fn read_errors(&self) -> u64 {
        self.w.walk_stats().read_errors
    }

    /// Drop per-round state a dump would keep for its summary.
    pub fn end_round(&mut self) {
        self.w.reset_round();
    }
}

/// Open a [`Session`] on `src` and run `f` with it.
pub fn session<R>(
    src: &dyn MemorySource,
    rt: &RuntimeLocation,
    opts: &DumpOptions,
    f: impl FnOnce(&mut Session<'_, '_>) -> Result<R>,
) -> Result<R> {
    check_supported(rt)?;
    if src.target().pointer_size != 8 {
        return Err(Error::Unsupported(format!(
            "{}-byte pointers (only 64-bit targets are supported)",
            src.target().pointer_size
        )));
    }
    let o = offsets_for(src, rt)?;
    let t = src.target();
    // Only the string and type tables of this writer are used.
    let mut out = SnapshotWriter::new(SnapshotInfo {
        format_version: FORMAT_VERSION,
        python: rt.version,
        pointer_size: t.pointer_size,
        target_little_endian: t.little_endian,
        os: t.os,
        arch: t.arch,
        captured_at: 0,
        source: SourceInfo {
            kind: opts.source_kind,
            reference: opts.source_ref.clone(),
        },
        contents_captured: opts.capture_contents,
        truncated: false,
        free_threaded: rt.free_threaded,
        debug_build: rt.debug_build,
    })?;
    let mut w = walker::Walker::new(src, o, opts, &mut out);
    w.start_capture();
    let mut s = Session {
        w: &mut w,
        runtime: rt.runtime_addr,
    };
    f(&mut s)
}
