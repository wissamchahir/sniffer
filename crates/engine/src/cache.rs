#[cfg(windows)]
mod windows;

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::folders::Folders;
#[cfg(windows)]
use windows::{remove_entry, replace};

const CACHE: &str = "Cache";
pub const LISTS_SHELF: &str = "lists";
pub const LOOKUPS_SHELF: &str = "lookups";
const PARTIAL: &str = ".partial";
const LONGEST_FILE_NAME: usize = 255;
static STAGES: AtomicU64 = AtomicU64::new(0);

const DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileName(String);

impl FileName {
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        let is_plain = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        let has_a_plain_start = name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
        let has_a_plain_end = !name.ends_with('.');
        let stem = name.split_once('.').map_or(name.as_str(), |(stem, _)| stem);
        let is_device = DEVICE_NAMES
            .iter()
            .any(|device| device.eq_ignore_ascii_case(stem));
        let is_partial = name.ends_with(PARTIAL);
        let has_room_for_a_partial_file =
            partial_file_name(&name, u32::MAX, u64::MAX).len() <= LONGEST_FILE_NAME;
        (is_plain
            && has_a_plain_start
            && has_a_plain_end
            && !is_device
            && !is_partial
            && has_room_for_a_partial_file)
            .then_some(Self(name))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub(crate) fn known(name: &str) -> Self {
        Self(name.to_owned())
    }
}

#[cfg(not(windows))]
fn remove_entry(path: &Path) -> io::Result<()> {
    fs::remove_dir(path).or_else(|_| fs::remove_file(path))
}

#[cfg(not(windows))]
fn replace(source: &Path, target: &Path) -> io::Result<()> {
    fs::rename(source, target)
}

fn partial_file_name(name: &str, process: u32, stage: u64) -> String {
    format!("{name}.{process}-{stage}{PARTIAL}")
}

#[derive(Clone)]
pub struct Shelf {
    sniffer: PathBuf,
    cache: PathBuf,
    folder: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    Synced,
    Unsynced,
}

impl Shelf {
    #[must_use]
    pub fn open(folders: &Folders, owner: &FileName) -> Self {
        let sniffer = folders.local().to_path_buf();
        let cache = sniffer.join(CACHE);
        let folder = cache.join(&owner.0);
        Self {
            sniffer,
            cache,
            folder,
        }
    }

    pub fn sweep(&self) {
        if !self.is_built() {
            return;
        }
        fs::read_dir(&self.folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(PARTIAL))
            .filter(|entry| File::open(entry.path()).is_ok_and(|file| file.try_lock().is_ok()))
            .for_each(|entry| {
                let _ = fs::remove_file(entry.path());
            });
    }

    fn folders(&self) -> [&Path; 3] {
        [&self.sniffer, &self.cache, &self.folder]
    }

    fn is_built(&self) -> bool {
        self.folders()
            .into_iter()
            .all(|folder| fs::symlink_metadata(folder).is_ok_and(|metadata| metadata.is_dir()))
    }

    fn build(&self) -> io::Result<()> {
        for folder in self.folders() {
            if fs::symlink_metadata(folder).is_ok_and(|metadata| !metadata.is_dir()) {
                remove_entry(folder)?;
            }
            fs::create_dir_all(folder)?;
        }
        Ok(())
    }

    pub fn read(&self, name: &FileName) -> io::Result<Option<Vec<u8>>> {
        if !self.is_built() {
            return Ok(None);
        }
        match fs::read(self.folder.join(&name.0)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn names(&self) -> io::Result<Vec<FileName>> {
        if !self.is_built() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Some(name) = entry.file_name().to_str().and_then(FileName::new)
            {
                names.push(name);
            }
        }
        names.sort_by(|first, second| first.0.cmp(&second.0));
        Ok(names)
    }

    pub fn remove(&self, name: &FileName) -> io::Result<()> {
        if !self.is_built() {
            return Ok(());
        }
        match fs::remove_file(self.folder.join(&name.0)) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    pub fn put(&self, name: &FileName, bytes: &[u8], durability: Durability) -> io::Result<()> {
        let mut staged = self.stage(name)?;
        staged.write_all(bytes)?;
        match durability {
            Durability::Synced => staged.written()?.commit(),
            Durability::Unsynced => staged.finish()?.commit(),
        }
    }

    pub fn stage(&self, name: &FileName) -> io::Result<Staged> {
        self.build()?;
        let stage = STAGES.fetch_add(1, Ordering::Relaxed);
        let path = self
            .folder
            .join(partial_file_name(&name.0, process::id(), stage));
        let partial = Partial {
            file: File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?,
            path,
            target: self.folder.join(&name.0),
            is_committed: false,
        };
        partial.file.try_lock()?;
        Ok(Staged(partial))
    }

    pub fn hold(&self, name: &FileName) -> io::Result<Held> {
        self.build()?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.folder.join(&name.0))?;
        file.try_lock()?;
        Ok(Held { file })
    }
}

pub struct Held {
    file: File,
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Held {
    #[cfg(test)]
    fn forked(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }
}

struct Partial {
    file: File,
    path: PathBuf,
    target: PathBuf,
    is_committed: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.is_committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct Staged(Partial);

impl Write for Staged {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.file.flush()
    }
}

impl Staged {
    fn finish(self) -> io::Result<Written> {
        let Self(partial) = self;
        partial.file.unlock()?;
        partial.file.try_lock_shared()?;
        Ok(Written(partial))
    }

    pub fn written(self) -> io::Result<Written> {
        let Self(partial) = self;
        partial.file.sync_all()?;
        Self(partial).finish()
    }
}

pub struct Written(Partial);

impl Written {
    pub fn read(&mut self) -> io::Result<Vec<u8>> {
        self.0.file.rewind()?;
        let mut bytes = Vec::new();
        self.0.file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub fn commit(mut self) -> io::Result<()> {
        replace(&self.0.path, &self.0.target)?;
        self.0.is_committed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Write};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::{env, fs};

    use super::{Durability, FileName, Shelf, Staged};
    use crate::folders::Folders;

    const SCRATCH: &str = "SNIFFER_CACHE_SCRATCH";

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let folder =
                env::temp_dir().join(format!("sniffer-cache-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }

        fn shelf(&self) -> Shelf {
            shelf_under(&self.0)
        }

        fn cache_folder(&self) -> PathBuf {
            self.0.join("Local").join("Sniffer").join("Cache")
        }

        fn shelf_folder(&self) -> PathBuf {
            self.cache_folder().join("lists")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shelf_under(root: &Path) -> Shelf {
        let folders = Folders::under(&root.join("Roaming"), &root.join("Local"));
        Shelf::open(&folders, &name("lists"))
    }

    fn name(text: &str) -> FileName {
        FileName::new(text).expect("a plain file name")
    }

    fn save(shelf: &Shelf, file: &FileName, contents: &[u8]) {
        try_save(shelf, file, contents).expect("the download saved");
    }

    fn try_save(shelf: &Shelf, file: &FileName, contents: &[u8]) -> io::Result<()> {
        let mut staged = shelf.stage(file)?;
        staged.write_all(contents)?;
        staged.written()?.commit()
    }

    fn save_staged(staged: Staged) {
        staged
            .written()
            .expect("the download synced")
            .commit()
            .expect("the download committed");
    }

    #[cfg(unix)]
    fn link(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).expect("a symbolic link");
    }

    #[cfg(unix)]
    fn make_read_only(_link: &Path) {}

    #[cfg(windows)]
    fn make_read_only(link: &Path) {
        let output = Command::new("attrib")
            .args(["+r", "/L"])
            .arg(link)
            .output()
            .expect("attrib runs");
        assert!(output.status.success(), "{output:?}");
    }

    #[cfg(windows)]
    fn link(link: &Path, target: &Path) {
        let output = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink runs");
        assert!(output.status.success(), "{output:?}");
    }

    fn snapshot(folder: &Path) -> Vec<(PathBuf, String)> {
        let mut found = Vec::new();
        for entry in fs::read_dir(folder).expect("a folder") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                found.extend(snapshot(&path));
            } else {
                let contents = fs::read_to_string(&path).expect("a file");
                found.push((path, contents));
            }
        }
        found.sort();
        found
    }

    fn files_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .expect("a folder")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn accepts_one_plain_file_name_only() {
        for plain in [
            "mullvad.json",
            "as13335.json",
            "geo-whois-asn-country_2026-11-07.mmdb",
            "com10",
            "console.json",
            "nul-list.json",
        ] {
            assert_eq!(FileName::new(plain), Some(FileName(plain.to_owned())));
        }
        for refused in [
            "",
            ".",
            "..",
            ".hidden",
            "-dash",
            "lists/mullvad.json",
            "lists\\mullvad.json",
            "C:mullvad.json",
            "mullvad json",
            "mullvad.json.",
            "mullvad.json.partial",
            "MULLVAD.JSON.PARTIAL",
            "con",
            "NUL.txt",
            "Com1.tar.gz",
            "LPT9",
            "COM\u{b9}",
            "gr\u{fc}n.json",
        ] {
            assert_eq!(FileName::new(refused), None, "{refused}");
        }
    }

    #[test]
    fn names_and_owners_that_differ_only_in_case_are_one_file_and_one_folder() {
        assert_eq!(FileName::new("AS13335.json"), FileName::new("as13335.json"));
        let scratch = Scratch::new("case");
        let folders = Folders::under(&scratch.0.join("Roaming"), &scratch.0.join("Local"));
        let upper = Shelf::open(&folders, &name("Lists"));
        save(&upper, &name("GEO.mmdb"), b"first");
        save(&upper, &name("geo.MMDB"), b"second");
        let lower = scratch.shelf();
        assert_eq!(
            lower.read(&name("geo.mmdb")).expect("a read"),
            Some(b"second".to_vec())
        );
        assert_eq!(lower.names().expect("the names"), [name("Geo.Mmdb")]);
        assert_eq!(files_in(&scratch.cache_folder()), ["lists"]);
        assert_eq!(files_in(&scratch.shelf_folder()), ["geo.mmdb"]);
    }

    #[test]
    fn refuses_a_name_whose_partial_file_name_would_be_too_long() {
        let longest = 255 - ".4294967295-18446744073709551615.partial".len();
        for too_long in [longest + 1, 248, 255] {
            assert_eq!(FileName::new(&"a".repeat(too_long)), None, "{too_long}");
        }
        let scratch = Scratch::new("longest");
        let shelf = scratch.shelf();
        let longest_name = name(&"a".repeat(longest));
        save(&shelf, &longest_name, b"relays");
        assert_eq!(
            shelf.read(&longest_name).expect("a read"),
            Some(b"relays".to_vec())
        );
        assert_eq!(shelf.names().expect("the names"), [longest_name]);
    }

    #[test]
    fn reads_back_a_committed_download() {
        let scratch = Scratch::new("read");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        assert_eq!(shelf.read(&mullvad).expect("a read"), None);
        save(&shelf, &mullvad, b"relays");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays".to_vec())
        );
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn a_commit_replaces_the_old_file() {
        let scratch = Scratch::new("replace");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        save(&shelf, &mullvad, b"old relays");
        save(&shelf, &mullvad, b"new");
        assert_eq!(shelf.read(&mullvad).expect("a read"), Some(b"new".to_vec()));
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn a_commit_replaces_a_read_only_old_file() {
        let scratch = Scratch::new("read-only-old");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        save(&shelf, &mullvad, b"old relays");
        let old_file = scratch.shelf_folder().join("mullvad.json");
        let mut permissions = fs::metadata(&old_file).expect("the old file").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&old_file, permissions).expect("made read-only");
        assert_eq!(
            try_save(&shelf, &mullvad, b"new").map_err(|error| error.kind()),
            Ok(())
        );
        assert_eq!(shelf.read(&mullvad).expect("a read"), Some(b"new".to_vec()));
    }

    #[test]
    fn a_commit_over_a_folder_reports_the_system_error() {
        let scratch = Scratch::new("commit-over-folder");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        fs::create_dir_all(scratch.shelf_folder().join("mullvad.json")).expect("a folder");
        #[cfg(windows)]
        let expected = ErrorKind::PermissionDenied;
        #[cfg(not(windows))]
        let expected = ErrorKind::IsADirectory;
        assert_eq!(
            try_save(&shelf, &mullvad, b"relays").map_err(|error| error.kind()),
            Err(expected)
        );
    }

    #[test]
    fn a_dropped_download_leaves_no_file() {
        let scratch = Scratch::new("dropped");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"half of the rel").expect("written");
        staged.flush().expect("flushed");
        drop(staged);
        assert_eq!(files_in(&scratch.shelf_folder()), Vec::<String>::new());
        assert_eq!(shelf.read(&mullvad).expect("a read"), None);
    }

    #[test]
    fn a_written_download_is_read_before_the_commit_and_dropped_without_it() {
        let scratch = Scratch::new("written");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        save(&shelf, &mullvad, b"old relays");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"refused relays").expect("written");
        let mut written = staged.written().expect("synced");
        assert_eq!(written.read().expect("a read"), b"refused relays");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"old relays".to_vec())
        );
        drop(written);
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"old relays".to_vec())
        );
    }

    #[test]
    fn a_parsed_download_commits_the_bytes_the_parser_read() {
        let scratch = Scratch::new("parsed");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        save(&shelf, &mullvad, b"old relays");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"new relays").expect("written");
        let mut written = staged.written().expect("synced");
        assert_eq!(written.read().expect("a read"), b"new relays");
        assert_eq!(written.read().expect("a second read"), b"new relays");
        written.commit().expect("the parsed download committed");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"new relays".to_vec())
        );
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn two_downloads_of_one_name_commit_their_own_bytes() {
        let scratch = Scratch::new("two-downloads");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut first = shelf.stage(&mullvad).expect("a partial file");
        first.write_all(b"first relays").expect("written");
        let mut first = first.written().expect("synced");
        assert_eq!(first.read().expect("a read"), b"first relays");
        let mut second = shelf.stage(&mullvad).expect("a second partial file");
        second.write_all(b"second").expect("written");
        first.commit().expect("the first download committed");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"first relays".to_vec())
        );
        second
            .written()
            .expect("synced")
            .commit()
            .expect("the second download committed");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"second".to_vec())
        );
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn dropping_a_second_download_of_one_name_keeps_the_first() {
        let scratch = Scratch::new("drop-second");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut first = shelf.stage(&mullvad).expect("a partial file");
        first.write_all(b"first relays").expect("written");
        drop(shelf.stage(&mullvad).expect("a second partial file"));
        save_staged(first);
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"first relays".to_vec())
        );
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn the_next_write_rebuilds_a_missing_cache() {
        let scratch = Scratch::new("missing");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        save(&shelf, &mullvad, b"relays");
        fs::remove_dir_all(scratch.cache_folder()).expect("the cache deleted");
        assert_eq!(shelf.read(&mullvad).expect("a read"), None);
        save(&shelf, &mullvad, b"relays again");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays again".to_vec())
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum InTheWay {
        File,
        DanglingLink,
        LinkOutside,
        ReadOnlyLinkOutside,
    }

    #[derive(Debug, PartialEq)]
    struct Outcome {
        read_before: Result<Option<Vec<u8>>, ErrorKind>,
        names_before: Result<Vec<FileName>, ErrorKind>,
        removed: Result<(), ErrorKind>,
        saved: Result<(), ErrorKind>,
        read_after: Result<Option<Vec<u8>>, ErrorKind>,
        is_a_real_folder: bool,
        outside: Vec<(PathBuf, String)>,
    }

    fn put_in_the_way(depth: usize, in_the_way: InTheWay) -> (Outcome, Outcome) {
        let scratch = Scratch::new(&format!("in-the-way-{depth}-{in_the_way:?}"));
        let chain = [
            scratch.0.join("Local").join("Sniffer"),
            scratch.cache_folder(),
            scratch.shelf_folder(),
        ];
        let folder = &chain[depth];
        let outside = scratch.0.join("Documents");
        let seen_through_the_link = outside.join(
            scratch
                .shelf_folder()
                .strip_prefix(folder)
                .expect("a folder of the chain"),
        );
        fs::create_dir_all(&seen_through_the_link).expect("the outside folder made");
        fs::write(seen_through_the_link.join("mullvad.json"), b"user file").expect("a user file");
        fs::write(
            seen_through_the_link.join("thesis.docx.partial"),
            b"user draft",
        )
        .expect("a user draft");
        fs::create_dir_all(folder.parent().expect("a parent")).expect("the parent made");
        match in_the_way {
            InTheWay::File => fs::write(folder, b"not a folder").expect("a file"),
            InTheWay::DanglingLink => link(folder, &scratch.0.join("gone")),
            InTheWay::LinkOutside => link(folder, &outside),
            InTheWay::ReadOnlyLinkOutside => {
                link(folder, &outside);
                make_read_only(folder);
            }
        }
        let outside_before = snapshot(&outside);
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let observed = Outcome {
            read_before: shelf.read(&mullvad).map_err(|error| error.kind()),
            names_before: shelf.names().map_err(|error| error.kind()),
            removed: shelf.remove(&mullvad).map_err(|error| error.kind()),
            saved: try_save(&shelf, &mullvad, b"relays").map_err(|error| error.kind()),
            read_after: shelf.read(&mullvad).map_err(|error| error.kind()),
            is_a_real_folder: fs::symlink_metadata(folder).is_ok_and(|metadata| metadata.is_dir()),
            outside: snapshot(&outside),
        };
        let expected = Outcome {
            read_before: Ok(None),
            names_before: Ok(Vec::new()),
            removed: Ok(()),
            saved: Ok(()),
            read_after: Ok(Some(b"relays".to_vec())),
            is_a_real_folder: true,
            outside: outside_before,
        };
        (observed, expected)
    }

    #[test]
    fn a_file_or_link_at_a_cache_folder_is_replaced_without_touching_its_target() {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for in_the_way in [
            InTheWay::ReadOnlyLinkOutside,
            InTheWay::LinkOutside,
            InTheWay::DanglingLink,
            InTheWay::File,
        ] {
            for depth in [2, 1, 0] {
                let case = format!("{in_the_way:?} at depth {depth}");
                let (outcome, expectation) = put_in_the_way(depth, in_the_way);
                observed.push((case.clone(), outcome));
                expected.push((case, expectation));
            }
        }
        assert_eq!(observed, expected);
    }

    #[test]
    fn puts_a_whole_file_in_one_call() {
        let scratch = Scratch::new("put");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        shelf
            .put(&mullvad, b"old relays", Durability::Synced)
            .expect("the first put");
        shelf
            .put(&mullvad, b"new relays", Durability::Unsynced)
            .expect("the second put");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"new relays".to_vec())
        );
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
    }

    #[test]
    fn a_put_over_a_folder_reports_the_system_error() {
        let scratch = Scratch::new("put-over-folder");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        fs::create_dir_all(scratch.shelf_folder().join("mullvad.json")).expect("a folder");
        #[cfg(windows)]
        let expected = ErrorKind::PermissionDenied;
        #[cfg(not(windows))]
        let expected = ErrorKind::IsADirectory;
        assert_eq!(
            shelf
                .put(&mullvad, b"relays", Durability::Synced)
                .map_err(|error| error.kind()),
            Err(expected)
        );
    }

    #[test]
    fn opening_a_shelf_deletes_nothing() {
        let scratch = Scratch::new("open-keeps");
        save(&scratch.shelf(), &name("mullvad.json"), b"relays");
        let leftover = scratch.shelf_folder().join("geo.mmdb.4242-7.partial");
        fs::write(&leftover, b"half").expect("a leftover");
        let shelf = scratch.shelf();
        assert_eq!(
            files_in(&scratch.shelf_folder()),
            ["geo.mmdb.4242-7.partial", "mullvad.json"]
        );
        assert_eq!(
            shelf.read(&name("mullvad.json")).expect("a read"),
            Some(b"relays".to_vec())
        );
    }

    #[test]
    fn sweeping_removes_the_partial_files_a_killed_run_left() {
        let scratch = Scratch::new("sweep");
        let mullvad = name("mullvad.json");
        save(&scratch.shelf(), &mullvad, b"relays");
        fs::write(
            scratch.shelf_folder().join("geo.mmdb.4242-7.partial"),
            b"half",
        )
        .expect("a leftover");
        let shelf = scratch.shelf();
        shelf.sweep();
        assert_eq!(files_in(&scratch.shelf_folder()), ["mullvad.json"]);
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays".to_vec())
        );
    }

    #[test]
    fn sweeping_keeps_a_download_in_flight() {
        let scratch = Scratch::new("reopen");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"relays").expect("written");
        scratch.shelf().sweep();
        save_staged(staged);
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays".to_vec())
        );
    }

    #[test]
    fn sweeping_keeps_a_checked_download() {
        let scratch = Scratch::new("reopen-checked");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"relays").expect("written");
        let written = staged.written().expect("synced");
        scratch.shelf().sweep();
        written.commit().expect("the checked download committed");
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays".to_vec())
        );
    }

    #[test]
    fn a_checked_download_never_blocks_a_reader() {
        let scratch = Scratch::new("checked-reader");
        let shelf = scratch.shelf();
        let mut staged = shelf.stage(&name("mullvad.json")).expect("a partial file");
        staged.write_all(b"relays").expect("written");
        let written = staged.written().expect("synced");
        assert_eq!(
            fs::read(&written.0.path).map_err(|error| error.raw_os_error()),
            Ok(b"relays".to_vec())
        );
    }

    #[test]
    fn another_process_sweeping_the_shelf_keeps_a_download_in_flight() {
        let scratch = Scratch::new("other-process");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        let mut staged = shelf.stage(&mullvad).expect("a partial file");
        staged.write_all(b"relays").expect("written");
        let output = Command::new(env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "cache::tests::alone::sweeps_the_shelf",
                "--ignored",
                "--test-threads=1",
            ])
            .env(SCRATCH, &scratch.0)
            .output()
            .expect("the test binary runs");
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success() && report.contains("1 passed"),
            "{report}"
        );
        save_staged(staged);
        assert_eq!(
            shelf.read(&mullvad).expect("a read"),
            Some(b"relays".to_vec())
        );
    }

    mod alone {
        use std::env;
        use std::path::PathBuf;

        use super::{SCRATCH, shelf_under};

        #[test]
        #[ignore = "runs alone in a fresh process, started by another_process_sweeping_the_shelf_keeps_a_download_in_flight"]
        fn sweeps_the_shelf() {
            let root = env::var_os(SCRATCH).expect("the scratch folder of the parent test");
            shelf_under(&PathBuf::from(root)).sweep();
        }
    }

    #[test]
    fn holds_a_file_against_a_second_holder_until_it_is_dropped() {
        let scratch = Scratch::new("hold");
        let shelf = scratch.shelf();
        let held = name("ledger.lock");
        let first = shelf.hold(&held).expect("the first holder");
        assert!(shelf.hold(&held).is_err());
        drop(first);
        let _second = shelf
            .hold(&held)
            .expect("the second holder once the first left");
        assert_eq!(files_in(&scratch.shelf_folder()), ["ledger.lock"]);
    }

    #[test]
    fn drops_a_held_file_even_while_a_fork_keeps_its_handle() {
        let scratch = Scratch::new("forked-hold");
        let shelf = scratch.shelf();
        let held = name("ledger.lock");
        let first = shelf.hold(&held).expect("the first holder");
        let forked = first.forked().expect("the handle a fork keeps");
        drop(first);
        let _second = shelf
            .hold(&held)
            .expect("the second holder once the first left");
        drop(forked);
        assert_eq!(files_in(&scratch.shelf_folder()), ["ledger.lock"]);
    }

    #[test]
    fn names_the_committed_files_only() {
        let scratch = Scratch::new("names");
        let shelf = scratch.shelf();
        assert_eq!(shelf.names().expect("no folder yet"), []);
        save(&shelf, &name("b.mmdb"), b"second");
        save(&shelf, &name("a.mmdb"), b"first");
        fs::create_dir(scratch.shelf_folder().join("c.mmdb")).expect("a folder");
        let _staged = shelf.stage(&name("d.mmdb")).expect("a partial file");
        assert_eq!(
            shelf.names().expect("the names"),
            [name("a.mmdb"), name("b.mmdb")]
        );
    }

    #[test]
    fn removes_a_file_and_takes_a_missing_one_as_removed() {
        let scratch = Scratch::new("remove");
        let shelf = scratch.shelf();
        let old = name("geo-2026-10.mmdb");
        save(&shelf, &old, b"october");
        save(&shelf, &name("geo-2026-11.mmdb"), b"november");
        shelf.remove(&old).expect("removed");
        shelf.remove(&old).expect("already removed");
        assert_eq!(files_in(&scratch.shelf_folder()), ["geo-2026-11.mmdb"]);
    }

    #[test]
    fn a_folder_where_a_file_belongs_is_an_error_not_a_missing_file() {
        let scratch = Scratch::new("folder-for-file");
        let shelf = scratch.shelf();
        let mullvad = name("mullvad.json");
        fs::create_dir_all(scratch.shelf_folder().join("mullvad.json")).expect("a folder");
        assert!(shelf.read(&mullvad).is_err());
        assert!(shelf.remove(&mullvad).is_err());
    }
}
