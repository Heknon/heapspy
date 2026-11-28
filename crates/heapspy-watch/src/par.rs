//! Data parallelism for the read-only phases of a round (page filtering,
//! header checks, edge resolution): split a slice into one contiguous
//! piece per thread, run them on scoped threads (the calling thread takes
//! the first), and return the results in order. The walker parses go
//! through [`crate::pool::Pool`] instead, whose threads keep their sessions.

/// Below this many items a phase stays on the calling thread: spawning
/// costs more than it saves.
pub const MIN_ITEMS: usize = 4096;

/// `f` over `items` on `threads` threads; results in order.
pub fn map<T: Sync, R: Send>(threads: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if threads <= 1 || items.len() < MIN_ITEMS {
        return items.iter().map(f).collect();
    }
    split(threads, items, &f)
}

fn split<T: Sync, R: Send>(threads: usize, items: &[T], f: &(impl Fn(&T) -> R + Sync)) -> Vec<R> {
    let per = items.len().div_ceil(threads);
    std::thread::scope(|s| {
        let mut parts = items.chunks(per);
        let first = parts.next().unwrap_or(&[]);
        let handles: Vec<_> = parts
            .map(|c| s.spawn(move || c.iter().map(f).collect::<Vec<R>>()))
            .collect();
        let mut out: Vec<R> = first.iter().map(f).collect();
        for h in handles {
            out.extend(h.join().expect("parallel phase panicked"));
        }
        out
    })
}

/// `f` over `items` in batches of `size` on `threads` threads (each batch
/// gives one result per item); results in order.
pub fn map_batches<T: Sync, R: Send>(
    threads: usize,
    items: &[T],
    size: usize,
    f: impl Fn(&[T]) -> Vec<R> + Sync,
) -> Vec<R> {
    let run = |part: &[T]| -> Vec<R> { part.chunks(size).flat_map(&f).collect() };
    if threads <= 1 || items.len() < MIN_ITEMS {
        return run(items);
    }
    let per = items.len().div_ceil(threads);
    let run = &run;
    std::thread::scope(|s| {
        let mut parts = items.chunks(per);
        let first = parts.next().unwrap_or(&[]);
        let handles: Vec<_> = parts.map(|c| s.spawn(move || run(c))).collect();
        let mut out = run(first);
        for h in handles {
            out.extend(h.join().expect("parallel phase panicked"));
        }
        out
    })
}

/// [`map`] for few, large items (no minimum count).
pub fn map_n<T: Sync, R: Send>(threads: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if threads <= 1 || items.len() < 2 {
        return items.iter().map(f).collect();
    }
    split(threads.min(items.len()), items, &f)
}

/// `f` over `items`, mutably, on `threads` threads; results in order.
pub fn map_mut<T: Send, R: Send>(
    threads: usize,
    items: &mut [T],
    f: impl Fn(&mut T) -> R + Sync,
) -> Vec<R> {
    if threads <= 1 || items.len() < MIN_ITEMS {
        return items.iter_mut().map(f).collect();
    }
    let per = items.len().div_ceil(threads);
    let f = &f;
    std::thread::scope(|s| {
        let mut parts = items.chunks_mut(per);
        let first = parts.next().unwrap_or(&mut []);
        let handles: Vec<_> = parts
            .map(|c| s.spawn(move || c.iter_mut().map(f).collect::<Vec<R>>()))
            .collect();
        let mut out: Vec<R> = first.iter_mut().map(f).collect();
        for h in handles {
            out.extend(h.join().expect("parallel phase panicked"));
        }
        out
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_order() {
        let v: Vec<u64> = (0..100_000).collect();
        for t in [1, 2, 3, 7] {
            assert_eq!(
                super::map(t, &v, |x| x * 2),
                v.iter().map(|x| x * 2).collect::<Vec<_>>()
            );
            let mut w = v.clone();
            let r = super::map_mut(t, &mut w, |x| {
                *x += 1;
                *x
            });
            assert_eq!(r, w);
            assert_eq!(w[99_999], 100_000);
        }
    }
}
