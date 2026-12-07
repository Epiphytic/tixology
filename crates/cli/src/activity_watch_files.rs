use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Duration,
};

#[cfg(target_os = "macos")]
use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
use notify::{
    Event, EventKind,
    event::{CreateKind, ModifyKind, RemoveKind, RenameMode},
};

#[cfg(target_os = "linux")]
mod linux;

use serde_json::{Value, json};

const QUEUE_CAPACITY: usize = 256;
const MAX_PATH_BYTES: usize = 4096;
const FENCE_TIMEOUT: Duration = Duration::from_millis(750);

#[derive(Default)]
struct Pending {
    messages: Vec<Value>,
    dropped: u32,
    flush: bool,
    marker: Option<PathBuf>,
    closed: bool,
}

#[derive(Default)]
struct Queue {
    pending: Mutex<Pending>,
    changed: Condvar,
}

impl Queue {
    fn push(&self, message: Value) {
        let mut pending = self.pending.lock().unwrap();
        if pending.messages.len() < QUEUE_CAPACITY {
            pending.messages.push(message);
        } else {
            pending.dropped = pending.dropped.saturating_add(1);
        }
        self.changed.notify_one();
    }

    fn finish_flush(&self, pending: &mut Pending, observed: bool) {
        // Reserve room for the fence even if the observation queue is full.
        let dropped = std::mem::take(&mut pending.dropped);
        if dropped > 0 {
            pending
                .messages
                .push(json!({"gap": "overflow", "count": dropped}));
        }
        if observed {
            pending.messages.push(json!({"flushed": true}));
        } else {
            pending.messages.push(gap("unavailable"));
            pending
                .messages
                .push(json!({"flushed": true, "fenced": false}));
        }
        pending.flush = true;
        self.changed.notify_all();
    }

    fn observe_marker(&self, event: &Event) {
        if !matches!(event.kind, EventKind::Create(_)) {
            return;
        }
        let mut pending = self.pending.lock().unwrap();
        if pending
            .marker
            .as_ref()
            .is_some_and(|path| event.paths.contains(path))
        {
            pending.marker = None;
            self.finish_flush(&mut pending, true);
        }
    }

    fn flush(&self, marker: Option<PathBuf>) {
        let mut pending = self.pending.lock().unwrap();
        while pending.flush {
            pending = self.changed.wait(pending).unwrap();
        }
        let Some(marker) = marker else {
            self.finish_flush(&mut pending, false);
            return;
        };
        pending.marker = Some(marker.clone());
        drop(pending);

        // Creating an empty marker in the metadata watch puts the fence in the same
        // native stream as worktree changes. The callback orders the acknowledgment.
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .is_ok();
        let mut pending = self.pending.lock().unwrap();
        if created {
            (pending, _) = self
                .changed
                .wait_timeout_while(pending, FENCE_TIMEOUT, |pending| pending.marker.is_some())
                .unwrap();
        }
        if pending.marker.take().is_some() {
            self.finish_flush(&mut pending, false);
        }
        drop(pending);
        if created {
            let _ = fs::remove_file(marker);
        }
    }

    fn read_control(&self, mut input: impl BufRead, marker_dir: Option<&Path>) {
        let mut sequence = 0u64;
        let mut line = [0; 5];
        let mut size = 0;
        while let Ok(bytes) = input.fill_buf() {
            if bytes.is_empty() {
                break;
            }
            for &byte in bytes {
                if byte == b'\n' {
                    if size == line.len() && &line == b"flush" {
                        sequence += 1;
                        self.flush(marker_dir.map(|dir| dir.join(sequence.to_string())));
                    }
                    size = 0;
                } else if size <= line.len() {
                    if let Some(slot) = line.get_mut(size) {
                        *slot = byte;
                    }
                    size += 1;
                }
            }
            let consumed = bytes.len();
            input.consume(consumed);
        }
        let mut pending = self.pending.lock().unwrap();
        pending.closed = true;
        self.changed.notify_one();
    }

    fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        loop {
            let mut pending = self.pending.lock().unwrap();
            while !(pending.closed || pending.dropped > 0 || !pending.messages.is_empty()) {
                pending = self.changed.wait(pending).unwrap();
            }
            let marker = pending.marker.take();
            let batch = std::mem::take(&mut *pending);
            pending.marker = marker;
            self.changed.notify_all();
            drop(pending);

            if batch.closed && !batch.flush {
                return Ok(());
            }
            for message in batch.messages {
                writeln!(output, "{message}")?;
            }
            if batch.dropped > 0 {
                writeln!(
                    output,
                    "{}",
                    json!({"gap": "overflow", "count": batch.dropped})
                )?;
            }
            output.flush()?;
            if batch.closed {
                return Ok(());
            }
        }
    }
}

pub(crate) fn run(root: &Path, git_dir: Option<&Path>) -> io::Result<()> {
    let mut output = io::stdout().lock();
    if !root.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return writeln!(output, "{}", gap("unavailable"));
    }
    #[cfg(target_os = "linux")]
    let normalized = std::path::absolute(root);
    #[cfg(target_os = "macos")]
    let normalized = root.canonicalize();
    let Ok(root) = normalized else {
        return writeln!(output, "{}", gap("unavailable"));
    };

    let git_dir = git_dir
        .filter(|dir| dir.symlink_metadata().is_ok_and(|meta| meta.is_dir()))
        .and_then(|dir| dir.canonicalize().ok())
        .filter(|dir| dir != &root);
    let marker_dir = git_dir.as_ref().and_then(|dir| {
        tempfile::Builder::new()
            .prefix("tix-activity-")
            .tempdir_in(dir)
            .ok()
    });

    let queue = Arc::new(Queue::default());
    let marker_path = marker_dir.as_ref().map(|dir| dir.path().to_owned());
    let Ok((_watcher, marker_path)) = start_watch(root, git_dir, marker_path, Arc::clone(&queue))
    else {
        return writeln!(output, "{}", gap("unavailable"));
    };
    writeln!(output, "{}", json!({"ready": true}))?;
    output.flush()?;

    let controls = Arc::clone(&queue);
    if thread::Builder::new()
        .spawn(move || controls.read_control(io::stdin().lock(), marker_path.as_deref()))
        .is_err()
    {
        return writeln!(output, "{}", gap("unavailable"));
    }
    queue.write_to(output)
}

#[cfg(target_os = "linux")]
use linux::start_watch;

#[cfg(target_os = "macos")]
fn start_watch(
    root: PathBuf,
    git_dir: Option<PathBuf>,
    marker_path: Option<PathBuf>,
    events: Arc<Queue>,
) -> notify::Result<(RecommendedWatcher, Option<PathBuf>)> {
    let event_root = root.clone();
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<Event>| match result {
            Ok(event) => {
                events.observe_marker(&event);
                observe(&event_root, git_dir.as_deref(), &event, |message| {
                    events.push(message)
                });
            }
            Err(_) => events.push(gap("unavailable")),
        },
        Config::default().with_follow_symlinks(false),
    )?;
    watcher.watch(&root, RecursiveMode::Recursive)?;
    let marker_path = marker_path.filter(|path| {
        path.starts_with(&root) || watcher.watch(path, RecursiveMode::NonRecursive).is_ok()
    });
    Ok((watcher, marker_path))
}

fn gap(reason: &str) -> Value {
    json!({"gap": reason})
}

fn metadata_path(root: &Path, git_dir: Option<&Path>, path: &Path) -> bool {
    path.starts_with(root.join(".git")) || git_dir.is_some_and(|dir| path.starts_with(dir))
}

fn relative<'a>(root: &Path, path: &'a Path) -> Option<&'a str> {
    let relative = path.strip_prefix(root).ok()?;
    let text = relative.to_str()?;
    if text.is_empty()
        || text.len() > MAX_PATH_BYTES
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return None;
    }
    Some(text)
}

fn observe(root: &Path, git_dir: Option<&Path>, event: &Event, mut send: impl FnMut(Value)) {
    if event.need_rescan() {
        send(gap("overflow"));
        return;
    }
    let split_rename = matches!(
        event.kind,
        EventKind::Modify(ModifyKind::Name(RenameMode::From | RenameMode::To))
    );
    let tracker = event.tracker().filter(|_| split_rename);
    if tracker.is_none()
        && !event.paths.is_empty()
        && event
            .paths
            .iter()
            .all(|path| metadata_path(root, git_dir, path))
    {
        return;
    }
    let operation = match event.kind {
        EventKind::Create(CreateKind::Folder) => return,
        EventKind::Remove(RemoveKind::Folder) if !event.paths.iter().any(|path| path == root) => {
            return;
        }
        EventKind::Create(_) => "create",
        EventKind::Remove(_) => "delete",
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => "from",
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => "to",
        // inotify also emits both tracked endpoints separately.
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if event.tracker().is_some() => {
            return;
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            let [source, destination] = event.paths.as_slice() else {
                send(gap("unavailable"));
                return;
            };
            let exposed = |path| {
                if metadata_path(root, git_dir, path) {
                    None
                } else {
                    relative(root, path)
                }
            };
            match (exposed(source), exposed(destination)) {
                (Some(path), Some(destination)) => send(json!({
                    "op": "rename", "path": path, "destination": destination
                })),
                (Some(path), None) => {
                    send(json!({"op": "rename", "path": path}));
                    send(gap("excluded"));
                }
                (None, Some(destination)) => {
                    send(json!({"op": "rename", "destination": destination}));
                    send(gap("excluded"));
                }
                (None, None) => send(gap("excluded")),
            }
            return;
        }
        // FSEvents can identify a renamed path without identifying its role.
        EventKind::Modify(ModifyKind::Name(_)) => "renamed",
        EventKind::Modify(_) => "modify",
        EventKind::Access(_) => return,
        EventKind::Any | EventKind::Other => {
            send(gap("unavailable"));
            return;
        }
    };

    for path in &event.paths {
        if metadata_path(root, git_dir, path) {
            if let Some(tracker) = tracker {
                send(json!({"op": operation, "tracker": tracker}));
            }
            continue;
        }
        if path == root {
            if matches!(operation, "delete" | "from") {
                send(gap("unavailable"));
            }
        } else if let Some(path) = relative(root, path) {
            let mut message = json!({"op": operation, "path": path});
            if let Some(tracker) = tracker {
                message["tracker"] = json!(tracker);
            }
            send(message);
        } else {
            if let Some(tracker) = tracker {
                send(json!({"op": operation, "tracker": tracker}));
            }
            send(gap("excluded"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_the_visible_side_of_a_rename_without_exposing_metadata() {
        let root = Path::new("/worktree");
        for (from, to, expected) in [
            (
                "/worktree/.git/internal",
                "/worktree/public",
                json!({"op": "rename", "destination": "public"}),
            ),
            (
                "/worktree/public",
                "/worktree/.git/internal",
                json!({"op": "rename", "path": "public"}),
            ),
        ] {
            let event = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(from.into())
                .add_path(to.into());
            let mut records = Vec::new();
            observe(root, None, &event, |message| records.push(message));
            assert_eq!(records, [expected, json!({"gap": "excluded"})]);
        }
    }

    #[test]
    fn masks_a_tracked_metadata_endpoint_while_preserving_its_cookie() {
        let root = Path::new("/worktree");
        let event = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
            .set_tracker(88)
            .add_path("/worktree/.git/internal".into());
        let mut records = Vec::new();
        observe(root, None, &event, |message| records.push(message));
        assert_eq!(records, [json!({"op": "from", "tracker": 88})]);
    }

    #[test]
    fn flush_drains_bounded_observations_and_reports_overflow_before_eof() {
        let queue = Queue::default();
        for path in 0..QUEUE_CAPACITY + 3 {
            queue.push(json!({"op": "modify", "path": path.to_string()}));
        }
        queue.read_control(io::Cursor::new(b"flush\n"), None);
        let mut output = Vec::new();
        queue.write_to(&mut output).unwrap();
        let records: Vec<Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), QUEUE_CAPACITY + 3);
        assert_eq!(records[0]["path"], "0");
        assert_eq!(
            records[QUEUE_CAPACITY],
            json!({"gap": "overflow", "count": 3})
        );
        assert_eq!(records[QUEUE_CAPACITY + 1], json!({"gap": "unavailable"}));
        assert_eq!(
            records[QUEUE_CAPACITY + 2],
            json!({"flushed": true, "fenced": false})
        );
    }
}
