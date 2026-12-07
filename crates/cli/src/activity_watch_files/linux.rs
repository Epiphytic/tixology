use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
    thread::{self, JoinHandle},
};

use inotify::{Event as InotifyEvent, EventMask, Inotify, WatchDescriptor, WatchMask};
use notify::{
    Event, EventKind,
    event::{CreateKind, ModifyKind, RemoveKind, RenameMode},
};

use serde_json::json;

use super::{MAX_PATH_BYTES, Queue, gap, metadata_path, observe};

const MAX_DIRECTORIES: usize = 512;
const DIRECTORY_EVENTS: WatchMask = WatchMask::CREATE
    .union(WatchMask::DELETE)
    .union(WatchMask::MODIFY)
    .union(WatchMask::ATTRIB)
    .union(WatchMask::CLOSE_WRITE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::MOVE_SELF)
    .union(WatchMask::DELETE_SELF);

struct Directory {
    path: PathBuf,
    file: File,
}

impl Directory {
    fn still_at_path(&self) -> bool {
        let identity = |meta: fs::Metadata| (meta.dev(), meta.ino());
        self.file
            .metadata()
            .ok()
            .map(identity)
            .is_some_and(|expected| {
                open_directory(&self.path)
                    .and_then(|file| file.metadata())
                    .is_ok_and(|current| identity(current) == expected)
            })
    }
}

struct Watches {
    inotify: Inotify,
    root: PathBuf,
    git_dir: Option<PathBuf>,
    paths: HashMap<WatchDescriptor, Directory>,
    marker: Option<(WatchDescriptor, Directory)>,
    queue: Arc<Queue>,
    partial_coverage: bool,
}

pub(super) fn start_watch(
    root: PathBuf,
    git_dir: Option<PathBuf>,
    marker_path: Option<PathBuf>,
    queue: Arc<Queue>,
) -> io::Result<(JoinHandle<()>, Option<PathBuf>)> {
    let mut watcher = Watches {
        inotify: Inotify::init()?,
        root: root.clone(),
        git_dir,
        paths: HashMap::new(),
        marker: None,
        queue,
        partial_coverage: false,
    };
    if let Some(path) = &marker_path {
        watcher.marker = open_directory(path).ok().and_then(|file| {
            let wd = watcher
                .inotify
                .watches()
                .add(
                    descriptor_path(&file),
                    WatchMask::CREATE | WatchMask::ONLYDIR,
                )
                .ok()?;
            Some((
                wd,
                Directory {
                    path: path.clone(),
                    file,
                },
            ))
        });
    }
    let marker_path = marker_path.filter(|_| watcher.marker.is_some());
    watcher.register_tree(root.clone(), open_directory(&root)?)?;
    let thread = thread::Builder::new().spawn(move || watcher.read_events())?;
    Ok((thread, marker_path))
}

impl Watches {
    fn mark_partial_coverage(&mut self) {
        if !self.partial_coverage {
            self.partial_coverage = true;
            // Reserve one record for the coverage state so a busy queue cannot
            // hide the fact that future windows also have missing coverage.
            let mut pending = self.queue.pending.lock().unwrap();
            pending
                .messages
                .push(json!({"gap": "unavailable", "persistent": true}));
            self.queue.changed.notify_one();
        }
    }

    fn registration_failed(&mut self, error: &io::Error) {
        if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) {
            // A candidate can disappear or be replaced before its watch is installed.
            self.queue.push(gap("unavailable"));
        } else {
            self.mark_partial_coverage();
        }
    }

    fn register_tree(&mut self, path: PathBuf, file: File) -> io::Result<()> {
        if self.paths.len() >= MAX_DIRECTORIES || path.as_os_str().len() > MAX_PATH_BYTES {
            self.mark_partial_coverage();
            return Err(io::Error::other("directory watch limit reached"));
        }
        let anchor = descriptor_path(&file);
        let dir = Directory {
            path: path.clone(),
            file,
        };
        if !self.visible_directory(&dir)? {
            return Ok(());
        }
        if !dir.still_at_path() {
            return Err(io::Error::other("directory moved before registration"));
        }

        // inotify follows only this kernel-owned descriptor link. Directory names
        // from traversal and events are opened once with O_NOFOLLOW, relative to
        // the parent descriptor. A replacement cannot redirect the registration.
        let wd = self.inotify.watches().add(
            &anchor,
            DIRECTORY_EVENTS | WatchMask::ONLYDIR | WatchMask::MASK_CREATE,
        )?;
        if !dir.still_at_path() {
            let _ = self.inotify.watches().remove(wd);
            return Err(io::Error::other("directory moved during registration"));
        }
        let children = fs::read_dir(&anchor);
        self.paths.insert(wd.clone(), dir);
        let children = children?;
        for entry in children {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let child = path.join(entry.file_name());
            if excluded_directory_name(&entry.file_name())
                || metadata_path(&self.root, self.git_dir.as_deref(), &child)
            {
                continue;
            }
            let result = open_directory_at(&self.paths[&wd].file, &entry.file_name())
                .and_then(|file| self.register_tree(child, file));
            if let Err(error) = result {
                self.registration_failed(&error);
                if self.paths.len() >= MAX_DIRECTORIES {
                    break;
                }
            }
        }
        Ok(())
    }

    fn visible_directory(&self, directory: &Directory) -> io::Result<bool> {
        if directory.path == self.root {
            return Ok(true);
        }
        if metadata_path(&self.root, self.git_dir.as_deref(), &directory.path) {
            return Ok(false);
        }
        // A nested checkout has either a .git directory or a .git pointer file.
        match fs::symlink_metadata(descriptor_path(&directory.file).join(".git")) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn invalidate(&mut self, path: &Path) {
        self.paths.retain(|wd, dir| {
            if dir.path.starts_with(path) {
                let _ = self.inotify.watches().remove(wd.clone());
                false
            } else {
                true
            }
        });
    }

    fn rebuild(&mut self) {
        // Lost events may include a directory moving out and back. Retire all
        // old descriptors before accepting further names from the stream.
        let root_file = self
            .paths
            .values()
            .find(|dir| dir.path == self.root && dir.still_at_path())
            .and_then(|dir| dir.file.try_clone().ok());
        self.invalidate(&self.root.clone());
        let restored =
            root_file.is_some_and(|file| self.register_tree(self.root.clone(), file).is_ok());
        if !restored {
            self.mark_partial_coverage();
        }
    }

    fn read_events(&mut self) {
        let mut buffer = [0; 16 * 1024];
        loop {
            match self.inotify.read_events_blocking(&mut buffer) {
                Ok(events) => {
                    for event in events {
                        self.handle(event);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.queue.push(gap("unavailable"));
                    return;
                }
            }
        }
    }

    fn handle(&mut self, event: InotifyEvent<&OsStr>) {
        let mask = event.mask;
        if mask.contains(EventMask::Q_OVERFLOW) {
            self.queue.push(gap("overflow"));
            self.rebuild();
            return;
        }
        if let Some((wd, dir)) = &self.marker {
            if event.wd == *wd {
                if mask.contains(EventMask::CREATE)
                    && let Some(name) = event.name
                    && dir.still_at_path()
                {
                    self.queue.observe_marker(
                        &Event::new(EventKind::Create(CreateKind::File))
                            .add_path(dir.path.join(name)),
                    );
                }
                return;
            }
        }
        let Some(dir) = self.paths.get(&event.wd) else {
            return;
        };
        let visibility = self.visible_directory(dir);
        if mask.intersects(
            EventMask::MOVE_SELF | EventMask::DELETE_SELF | EventMask::IGNORED | EventMask::UNMOUNT,
        ) || !dir.still_at_path()
            || !matches!(visibility, Ok(true))
        {
            let path = dir.path.clone();
            self.invalidate(&path);
            if path == self.root || visibility.is_err() {
                self.mark_partial_coverage();
            } else {
                self.queue.push(gap("unavailable"));
            }
            return;
        }
        let Some(name) = event.name else {
            return;
        };
        let path = dir.path.join(name);
        if metadata_path(&self.root, self.git_dir.as_deref(), &path) {
            return;
        }
        if mask.contains(EventMask::ISDIR) {
            if excluded_directory_name(name) {
                return;
            }
            if mask.intersects(EventMask::DELETE | EventMask::MOVED_FROM) {
                self.invalidate(&path);
                self.queue.push(gap("unavailable"));
            } else if mask.intersects(EventMask::CREATE | EventMask::MOVED_TO) {
                // There can be changes between arrival and registration.
                let opened = open_directory_at(&dir.file, name);
                match opened.and_then(|file| self.register_tree(path, file)) {
                    Ok(()) => self.queue.push(gap("unavailable")),
                    Err(error) => self.registration_failed(&error),
                }
            }
            return;
        }
        let kind = if mask.contains(EventMask::CREATE) {
            EventKind::Create(CreateKind::File)
        } else if mask.contains(EventMask::DELETE) {
            EventKind::Remove(RemoveKind::File)
        } else if mask.contains(EventMask::MOVED_FROM) {
            EventKind::Modify(ModifyKind::Name(RenameMode::From))
        } else if mask.contains(EventMask::MOVED_TO) {
            EventKind::Modify(ModifyKind::Name(RenameMode::To))
        } else {
            EventKind::Modify(ModifyKind::Any)
        };
        let mut observation = Event::new(kind).add_path(path);
        if event.cookie != 0 {
            observation = observation.set_tracker(event.cookie as usize);
        }
        observe(
            &self.root,
            self.git_dir.as_deref(),
            &observation,
            |message| self.queue.push(message),
        );
    }
}

fn excluded_directory_name(name: &OsStr) -> bool {
    // Prune the largest build and private trees before spending watch slots.
    // The collector still applies the complete path and Git ignore policies.
    [
        "target",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".ssh",
        ".aws",
        ".gnupg",
        ".tixology",
        ".codex",
        ".claude",
        ".agents",
        ".wrangler",
        ".secrets",
        ".kube",
        ".docker",
        ".dolt",
    ]
    .iter()
    .any(|excluded| {
        name.as_encoded_bytes()
            .eq_ignore_ascii_case(excluded.as_bytes())
    })
}

fn descriptor_path(file: &File) -> PathBuf {
    Path::new("/proc/self/fd").join(file.as_raw_fd().to_string())
}

fn open_directory_at(parent: &File, name: &OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: the directory descriptor and NUL-terminated name are live. The
    // flags require a directory and prohibit following the named component.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned an owned descriptor that File now closes.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_directory(path: &Path) -> io::Result<File> {
    let mut file = File::open("/")?;
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                file = open_directory_at(&file, name)?;
            }
            _ => {
                return Err(io::Error::other(
                    "directory path must be absolute and normalized",
                ));
            }
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_registration_when_the_opened_inode_has_moved() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let child = root.path().join("child");
        fs::create_dir(&child).unwrap();

        let root_file = open_directory(root.path()).unwrap();
        let child_file = open_directory_at(&root_file, OsStr::new("child")).unwrap();
        let moved = outside.path().join("moved");
        fs::rename(&child, &moved).unwrap();
        symlink(&moved, &child).unwrap();

        let mut watches = Watches {
            inotify: Inotify::init().unwrap(),
            root: root.path().to_owned(),
            git_dir: None,
            paths: HashMap::new(),
            marker: None,
            queue: Arc::new(Queue::default()),
            partial_coverage: false,
        };
        assert!(open_directory_at(&root_file, OsStr::new("child")).is_err());
        assert!(watches.register_tree(child, child_file).is_err());
        assert!(watches.paths.is_empty());
    }

    #[test]
    fn discards_observations_from_descriptors_retired_after_overflow() {
        let root = tempfile::tempdir().unwrap();
        let mut watches = Watches {
            inotify: Inotify::init().unwrap(),
            root: root.path().to_owned(),
            git_dir: None,
            paths: HashMap::new(),
            marker: None,
            queue: Arc::new(Queue::default()),
            partial_coverage: false,
        };
        watches
            .register_tree(root.path().to_owned(), open_directory(root.path()).unwrap())
            .unwrap();
        let retired = watches.paths.keys().next().unwrap().clone();
        watches.handle(InotifyEvent {
            wd: retired.clone(),
            mask: EventMask::Q_OVERFLOW,
            cookie: 0,
            name: None,
        });
        watches.handle(InotifyEvent {
            wd: retired,
            mask: EventMask::CREATE,
            cookie: 0,
            name: Some(OsStr::new("stale")),
        });
        assert_eq!(watches.paths.len(), 1);
        let pending = watches.queue.pending.lock().unwrap();
        assert_eq!(pending.messages, [gap("overflow")]);
    }
}
