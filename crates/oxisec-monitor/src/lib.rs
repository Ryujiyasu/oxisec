//! File system and process monitoring for oxisec.
//! Future: inotify watches, procfs scanning, eBPF hooks.

pub struct FileEvent {
    pub path: String,
    pub event_type: FileEventType,
}

pub enum FileEventType {
    Created,
    Modified,
    Deleted,
    Executed,
}
