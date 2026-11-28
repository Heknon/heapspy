//! `--features profile`: summarize a pprof sample of the watch loop.

use std::collections::HashMap;
use std::io::Write;

/// Write `path.svg` (flamegraph) and `path.txt`: the functions with the most
/// samples, by self time (leaf frame) and by total time (anywhere on the
/// stack).
pub fn write(path: &str, guard: &pprof::ProfilerGuard<'_>) -> anyhow::Result<()> {
    let report = guard.report().build()?;
    report.flamegraph(std::fs::File::create(format!("{path}.svg"))?)?;
    let mut selfc: HashMap<String, isize> = HashMap::new();
    let mut total: HashMap<String, isize> = HashMap::new();
    let mut all = 0isize;
    for (frames, &n) in &report.data {
        all += n;
        let names: Vec<String> = frames
            .frames
            .iter()
            .flat_map(|f| f.iter().map(|s| s.name()))
            .collect();
        if let Some(leaf) = names.first() {
            *selfc.entry(leaf.clone()).or_default() += n;
        }
        let mut seen = std::collections::HashSet::new();
        for name in names {
            if seen.insert(name.clone()) {
                *total.entry(name).or_default() += n;
            }
        }
    }
    let mut f = std::fs::File::create(format!("{path}.txt"))?;
    writeln!(f, "{all} samples")?;
    for (title, m) in [("self", &selfc), ("total", &total)] {
        let mut v: Vec<_> = m.iter().collect();
        v.sort_by_key(|(_, &n)| std::cmp::Reverse(n));
        writeln!(f, "\n== by {title} ==")?;
        for (name, n) in v.into_iter().take(45) {
            writeln!(
                f,
                "{:6.2}%  {}",
                100.0 * *n as f64 / all.max(1) as f64,
                name
            )?;
        }
    }
    Ok(())
}
