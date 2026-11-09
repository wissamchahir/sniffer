mod columns;
mod files;
mod history;
mod notebook;
mod reply;
mod rules;
mod service;

use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::Choice;

pub use files::FileFailure;
#[cfg(test)]
use files::{File, Unopened};
pub use history::{PeerHistory, StoredJoin};
pub use notebook::{
    Edit, EditError, HideRule, NonEmptyText, Notebook, PeerNotes, RuleKey, RuleKind, Stamped,
    has_words,
};
pub use reply::{Problem, ProblemFailure, StorageReply, ask};
pub use rules::StoredRules;
pub use service::{Command, Event, Query, StorageService};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub notebook: Notebook,
    pub skipped: usize,
    pub notebook_problem: Option<Problem>,
    pub history_problem: Option<Problem>,
    pub final_save_problem: Option<Problem>,
    pub saved: Option<SystemTime>,
    pub warnings: Vec<Problem>,
}

impl Stored {
    #[must_use]
    pub fn choice(&self) -> &Choice {
        self.notebook.choice()
    }

    #[must_use]
    pub fn notes(&self, peer: IpAddr) -> PeerNotes {
        self.notebook.peer(peer).cloned().unwrap_or_default()
    }

    #[must_use]
    pub fn label(&self, peer: IpAddr) -> Option<&Stamped> {
        self.notebook.peer(peer)?.label.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{
        Command, Edit, EditError, Event, File, FileFailure, NonEmptyText, Problem, ProblemFailure,
        Query, StorageReply, StorageService, Stored, StoredRules, ask,
    };
    use crate::block::AddressBlock;
    use crate::capturing::{CaptureState, Closing, Command as CaptureCommand, Feed, Subscription};
    use crate::database::tests::Scratch;
    use crate::datagram::Direction;
    use crate::folders::{FolderError, Folders};
    use crate::lists::hiding::{Observed, RuleBook, RuleError, RuleId, Target};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::AsNumber;
    use crate::service::tests::{has_settled_within, is_done_within};
    use crate::service::{Changes, Sink, start};
    use crate::sniffer::{Parts, Sniffer, StopError};
    use crate::storage::history::tests::datagram_at;
    #[cfg(unix)]
    use crate::storage::service::open_file;
    use crate::test_support::{FRIEND, TestCapture, approved};

    fn folders(scratch: &Scratch) -> Folders {
        Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        )
    }

    fn sniffer(folders: Result<Folders, FolderError>, computer: TestCapture) -> Sniffer {
        Sniffer::assemble(
            Parts {
                network: std::sync::Arc::new(crate::network::UnpluggedNetwork),
                lists: std::sync::Arc::new(crate::lists::tests::Computer::offline("storage")),
                lookups: Box::new(crate::lookups::UnpluggedLookups),
                capture: Box::new(computer),
                folders,
            },
            None,
        )
        .expect("the services start")
    }

    fn has_settled(sniffer: &Sniffer, within: Duration, is_done: impl Fn(&Stored) -> bool) -> bool {
        has_settled_within(&sniffer.changes, &sniffer.storage, within, is_done)
    }

    fn label(text: &str) -> Edit {
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse(text),
        }
    }

    #[test]
    fn hide_rules_saved_in_the_notebook_hide_the_same_peers_after_a_restart() {
        let scratch = Scratch::new("service-rules");
        let first = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&first.storage).expect("a notebook"),
        ))
        .expect("a book");
        let targets = [
            Target::Address(FRIEND.into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(AsNumber(13_335)),
            Target::Organization("Example Mobile".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        let ids = targets
            .clone()
            .map(|target| book.add(approved(target)).expect("a saved rule"));
        assert_eq!(
            book.add(approved(Target::Network(AsNumber(13_335)))),
            Err(RuleError::DuplicateRule)
        );
        assert_eq!(
            book.turn_off(RuleId(99)),
            Err(RuleError::NoSuchRule(RuleId(99)))
        );
        std::thread::sleep(Duration::from_millis(20));
        book.turn_off(ids[1]).expect("a switched rule");
        book.remove(ids[0]).expect("a removed rule");
        let kept = |book: &RuleBook| {
            book.rules()
                .iter()
                .map(|rule| (rule.id, rule.target.clone(), rule.is_on))
                .collect::<Vec<_>>()
        };
        let before = kept(&book);
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&second.storage).expect("a notebook"),
        ))
        .expect("a book");
        assert_eq!(kept(&book), before);
        assert_eq!(
            before,
            [
                (ids[1], targets[1].clone(), false),
                (ids[2], targets[2].clone(), true),
                (ids[3], targets[3].clone(), true),
                (ids[4], targets[4].clone(), true),
            ]
        );
        let added = book
            .add(approved(Target::Address(
                Ipv4Addr::new(203, 0, 113, 8).into(),
            )))
            .expect("a saved rule");
        assert_eq!(added, RuleId(6));
        book.remove(added).expect("a removed rule");
        let reused = book
            .add(approved(Target::Address(
                Ipv4Addr::new(203, 0, 113, 9).into(),
            )))
            .expect("a saved rule");
        assert_eq!(reused, RuleId(7));
        let peer = |address: Ipv4Addr, organization: Option<&str>| Observed {
            address: address.into(),
            network: None,
            organization: organization.map(str::to_owned),
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Hostname,
                is_stale: false,
            }),
        };
        let sorted = book.sort([
            peer(FRIEND, None),
            peer(Ipv4Addr::new(81, 2, 69, 160), Some("Example Mobile")),
        ]);
        assert_eq!(
            sorted
                .shown
                .iter()
                .map(|peer| peer.address)
                .collect::<Vec<_>>(),
            [IpAddr::from(FRIEND)]
        );
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, rule.target.clone()))
                .collect::<Vec<_>>(),
            [(Ipv4Addr::new(81, 2, 69, 160).into(), targets[3].clone())]
        );
        assert!(second.stop().is_ok());
    }

    #[test]
    fn a_rule_book_whose_storage_stopped_says_its_storage_stopped() {
        let scratch = Scratch::new("service-rules-stopped");
        let first = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&first.storage).expect("a notebook"),
        ))
        .expect("a book");
        assert!(first.stop().is_ok());
        assert_eq!(
            book.add(approved(Target::Address(FRIEND.into()))),
            Err(RuleError::Stopped)
        );
    }

    #[test]
    fn a_saved_label_is_published_before_the_reply_and_kept_after_a_restart() {
        let scratch = Scratch::new("service-label");
        let first = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let (published, heard) = mpsc::channel();
        let view = first.storage.view();
        let reply = StorageReply::to(Sink::new(move |_answer| {
            published
                .send(view.read(|stored| stored.label(FRIEND.into()).cloned()))
                .is_ok()
        }));
        assert!(
            first
                .storage
                .has_sent(Command::Edit(label("Friend"), reply))
        );
        let at_reply = heard
            .recv_timeout(crate::test_support::PATIENCE)
            .expect("the reply arrives");
        assert_eq!(at_reply.map(|label| label.text), Some("Friend".to_owned()));
        let refused = ask(&first.storage, |reply| {
            Command::Edit(
                Edit::AddToList {
                    list: String::new(),
                    peer: FRIEND.into(),
                },
                reply,
            )
        });
        assert_eq!(refused, Err(Problem::Edit(EditError::EmptyListName)));
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let kept = second
            .storage
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn an_ipv6_label_and_an_ipv6_block_rule_survive_a_restart_and_hide_the_peer() {
        const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        let scratch = Scratch::new("service-ipv6");
        let first = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        assert_eq!(
            ask(&first.storage, |reply| Command::Edit(
                Edit::Label {
                    peer: IpAddr::V6(FRIEND6),
                    text: NonEmptyText::parse("Friend"),
                },
                reply
            )),
            Ok(())
        );
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&first.storage).expect("a notebook"),
        ))
        .expect("a book");
        let block = AddressBlock::try_from("2001:4860::/32").expect("an IPv6 block");
        let id = book
            .add(approved(Target::Block(block)))
            .expect("a saved rule");
        assert_eq!(id, RuleId(1));
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let kept = second
            .storage
            .read(|stored| stored.label(IpAddr::V6(FRIEND6)).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        let book = RuleBook::open(Box::new(
            StoredRules::open(&second.storage).expect("a notebook"),
        ))
        .expect("a book");
        assert_eq!(
            book.rules()
                .iter()
                .map(|rule| (rule.id, rule.target.clone()))
                .collect::<Vec<_>>(),
            [(RuleId(1), Target::Block(block))]
        );
        let sorted = book.sort([Observed {
            address: IpAddr::V6(FRIEND6),
            network: None,
            organization: None,
            classification: Classification::Known(Typing {
                ip_type: IpType::Isp,
                matched: Matched::Hostname,
                is_stale: false,
            }),
        }]);
        assert_eq!(sorted.shown.len(), 0);
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, rule.id))
                .collect::<Vec<_>>(),
            [(IpAddr::V6(FRIEND6), RuleId(1))]
        );
        assert!(second.stop().is_ok());
    }

    #[test]
    fn an_edit_answers_from_its_commit_and_a_bad_row_leaves_the_rest_readable() {
        let scratch = Scratch::new("service-edit-bad-row");
        let folders = folders(&scratch);
        let database = File::Notebook.open(folders.local()).expect("a notebook");
        database
            .execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend'); INSERT INTO lists(name) VALUES (CAST(x'ff' AS TEXT));")
            .expect("a saved label and a bad list row");
        drop(database);
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        assert_eq!(opened.storage.read(|stored| stored.skipped), 1);
        assert_eq!(
            opened
                .storage
                .read(|stored| stored.notebook_problem.clone()),
            None
        );
        let published = |sniffer: &Sniffer| {
            sniffer
                .storage
                .read(|stored| stored.label(FRIEND.into()).map(|label| label.text.clone()))
        };
        assert_eq!(published(&opened), Some("Friend".to_owned()));
        assert_eq!(
            ask(&opened.storage, |reply| Command::Edit(
                label("Best friend"),
                reply
            )),
            Ok(())
        );
        assert_eq!(published(&opened), Some("Best friend".to_owned()));
        assert!(opened.stop().is_ok());
        let again = sniffer(Ok(folders), TestCapture::opened());
        assert_eq!(published(&again), Some("Best friend".to_owned()));
    }

    #[test]
    fn keeps_a_new_notebook_in_the_local_folder() {
        let scratch = Scratch::new("service-notebook-local");
        let folders = folders(&scratch);
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        assert_eq!(
            opened
                .storage
                .read(|stored| stored.notebook_problem.clone()),
            None
        );
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn moves_a_notebook_left_in_the_roaming_folder_to_the_local_one() {
        let scratch = Scratch::new("service-notebook-move");
        let folders = folders(&scratch);
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        super::notebook::apply(&old, &label("Friend")).expect("a stored label");
        drop(old);
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let kept = opened
            .storage
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn keeps_the_local_notebook_when_the_roaming_folder_also_holds_one() {
        let scratch = Scratch::new("service-notebook-both");
        let folders = folders(&scratch);
        for (folder, text) in [(&folders.local(), "Local"), (&folders.roaming(), "Roaming")] {
            let database = File::Notebook.open(folder).expect("a notebook");
            super::notebook::apply(&database, &label(text)).expect("a stored label");
        }
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let kept = opened
            .storage
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Local".to_owned()));
        assert!(folders.roaming().join("Sniffer.sqlite").is_file());
    }

    #[test]
    fn a_held_storage_is_a_problem_and_the_capture_still_runs() {
        let scratch = Scratch::new("service-held");
        let first = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let second = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        assert_eq!(
            second
                .storage
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            second.storage.read(|stored| stored.history_problem.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            ask(&second.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Err(Problem::Held)
        );
        assert_eq!(
            ask(&second.storage, |reply| Command::History(
                Query::Everyone,
                reply
            )),
            Err(Problem::Held)
        );
        assert!(second.capture.has_sent(CaptureCommand::start()));
        assert!(is_done_within(
            &second.changes,
            Duration::from_secs(1),
            || second
                .capture
                .read(|capturing| matches!(capturing.state(), CaptureState::Capturing { .. }))
        ));
        assert_eq!(
            ask(&first.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
    }

    #[test]
    fn leaves_a_newer_sniffers_file_alone_and_says_so() {
        let scratch = Scratch::new("service-newer");
        let local = folders(&scratch).local().to_owned();
        std::fs::create_dir_all(&local).expect("a folder");
        crate::database::Database::open(&local.join("Sniffer.sqlite"))
            .and_then(|future| future.execute("PRAGMA user_version = 9;"))
            .expect("a newer file");
        let opened = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        assert_eq!(
            opened
                .storage
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Newer { found: 9, known: 5 })
        );
        assert_eq!(
            opened.storage.read(|stored| stored.history_problem.clone()),
            None
        );
    }

    #[test]
    fn sets_a_corrupt_notebook_aside_and_starts_a_fresh_one() {
        let scratch = Scratch::new("service-corrupt");
        let folders = folders(&scratch);
        std::fs::create_dir_all(folders.local()).expect("a folder");
        std::fs::write(folders.local().join("Sniffer.sqlite"), "not a database")
            .expect("a corrupt file");
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let (unavailable, warnings) = opened
            .storage
            .read(|stored| (stored.notebook_problem.clone(), stored.warnings.clone()));
        assert_eq!(unavailable, None);
        assert_eq!(
            warnings,
            [Problem::Corrupt {
                file: "Sniffer.sqlite".to_owned(),
                kept_as: "Sniffer.sqlite.corrupt".to_owned()
            }]
        );
        assert_eq!(
            std::fs::read(folders.local().join("Sniffer.sqlite.corrupt")).ok(),
            Some(b"not a database".to_vec())
        );
        assert_eq!(
            ask(&opened.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
        assert!(opened.stop().is_ok());
        let again = sniffer(Ok(folders), TestCapture::opened());
        assert_eq!(again.storage.read(|stored| stored.warnings.clone()), []);
        let kept = again
            .storage
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_corrupt_file_it_cannot_set_aside() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("service-corrupt-read-only");
        let folder = scratch.path().join("Sniffer");
        std::fs::create_dir_all(&folder).expect("a folder");
        std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
        let mut permissions = std::fs::metadata(&folder)
            .expect("the folder")
            .permissions();
        permissions.set_mode(0o555);
        std::fs::set_permissions(&folder, permissions.clone()).expect("a read-only folder");
        let (database, warning) = open_file(File::Notebook, &folder);
        assert!(matches!(
            database.err(),
            Some(Problem::Failed(reason)) if !reason.to_string().is_empty()
        ));
        assert_eq!(warning, None);
        permissions.set_mode(0o755);
        std::fs::set_permissions(&folder, permissions).expect("the folder again");
    }

    #[test]
    fn refuses_the_notebook_when_its_new_folder_cannot_be_made() {
        let scratch = Scratch::new("service-notebook-blocked");
        let folders = folders(&scratch);
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        drop(old);
        std::fs::create_dir_all(folders.local().parent().expect("a parent"))
            .expect("the local folder");
        std::fs::write(folders.local(), "a file where the folder goes").expect("a file");
        let opened = sniffer(Ok(folders), TestCapture::opened());
        assert!(matches!(
            opened.storage.read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Failed(reason)) if !reason.to_string().is_empty()
        ));
    }

    #[test]
    fn without_folders_storage_says_why() {
        let lost = sniffer(
            Err(FolderError::Windows("Element not found.".to_owned())),
            TestCapture::opened(),
        );
        let problem = Problem::NoFolders("Element not found.".to_owned());
        assert_eq!(
            lost.storage.read(|stored| stored.notebook_problem.clone()),
            Some(problem.clone())
        );
        assert_eq!(
            ask(&lost.storage, |reply| Command::Edit(label("Friend"), reply)),
            Err(problem)
        );
    }

    #[test]
    fn an_unnamed_folder_failure_does_not_read_as_a_missing_appdata_folder() {
        let lost = sniffer(Err(FolderError::Unnamed), TestCapture::opened());
        assert_eq!(
            lost.storage.read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Failed(ProblemFailure::Refused(
                "Sniffer's cache files have no names".to_owned()
            )))
        );
    }

    #[test]
    fn stopping_ends_the_capture_service() {
        let scratch = Scratch::new("service-stop-capture");
        let sniffer = sniffer(Ok(folders(&scratch)), TestCapture::delivering(Vec::new()));
        let (feeds, receiver) = mpsc::channel();
        assert!(
            sniffer
                .capture
                .has_subscribed(Subscription::Feed(Sink::new(move |feed| feeds
                    .send(feed)
                    .is_ok())))
        );
        assert!(sniffer.capture.has_sent(CaptureCommand::start()));
        assert!(is_done_within(
            &sniffer.changes,
            Duration::from_secs(1),
            || sniffer
                .capture
                .read(|capturing| matches!(capturing.state(), CaptureState::Capturing { .. }))
        ));
        let capture = sniffer.capture.view();
        assert!(sniffer.stop().is_ok());
        assert!(capture.read(|capturing| matches!(capturing.state(), CaptureState::Stopped)));
        assert!(
            receiver
                .try_iter()
                .any(|feed| matches!(feed, Feed::Closed(_)))
        );
    }

    #[test]
    fn a_missing_folder_does_not_fail_a_command_that_never_saved() {
        let lost = sniffer(
            Err(FolderError::Windows("Element not found.".to_owned())),
            TestCapture::opened(),
        );
        assert!(lost.stop().is_ok());
    }

    #[test]
    fn records_the_capture_feed_saves_it_after_five_seconds_and_again_at_the_end() {
        let scratch = Scratch::new("service-history");
        let watching = sniffer(
            Ok(folders(&scratch)),
            TestCapture::delivering(vec![
                datagram_at(FRIEND, Direction::Sent, 100),
                datagram_at(FRIEND, Direction::Received, 60),
            ]),
        );
        assert!(watching.capture.has_sent(CaptureCommand::start()));
        assert!(has_settled(&watching, Duration::from_secs(7), |stored| {
            stored.saved.is_some()
        }));
        let found = ask(&watching.storage, |reply| {
            Command::History(Query::Peer(FRIEND.into()), reply)
        })
        .expect("history answers");
        assert_eq!(
            found
                .iter()
                .map(|found| (found.address, found.sniffs))
                .collect::<Vec<_>>(),
            [(IpAddr::from(FRIEND), 1)]
        );
        assert!(watching.capture.has_sent(CaptureCommand::Stop));
        assert!(watching.stop().is_ok());
        let again = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let everyone = ask(&again.storage, |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(
            everyone
                .iter()
                .map(|found| (found.join_count, found.sniffs))
                .collect::<Vec<_>>(),
            [(1, 1)]
        );
    }

    #[test]
    fn a_reply_never_sent_answers_that_the_service_stopped() {
        let (reply, answer) = StorageReply::<()>::channel();
        drop(reply);
        assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
        let (sender, heard) = mpsc::channel();
        let reply = StorageReply::to(Sink::new(move |answer| sender.send(answer).is_ok()));
        reply.send(Ok(7));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Ok(7)]);
    }

    #[test]
    fn says_each_problem_in_words() {
        assert_eq!(
            Problem::from(super::Unopened::Corrupt),
            Problem::Failed(ProblemFailure::Database(
                "a storage file is unreadable".to_owned()
            ))
        );
        assert_eq!(
            Problem::from(super::Unopened::Foreign("Sniffer.sqlite".to_owned())),
            Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned()))
        );
        let file = FileFailure::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(
            Problem::from(super::Unopened::File(file.clone())),
            Problem::Failed(ProblemFailure::File(file.clone()))
        );
        let words: Vec<String> = [
            Problem::NoFolders("Element not found.".to_owned()),
            Problem::Held,
            Problem::Newer { found: 2, known: 1 },
            Problem::Edit(EditError::EmptyListName),
            Problem::Edit(EditError::NotOnList),
            Problem::Edit(EditError::DuplicateRule),
            Problem::Edit(EditError::NoSuchRule),
            Problem::Corrupt {
                file: "Sniffer.sqlite".to_owned(),
                kept_as: "Sniffer.sqlite.corrupt".to_owned(),
            },
            Problem::Failed(ProblemFailure::Refused("disk I/O error".to_owned())),
            Problem::Failed(ProblemFailure::File(file)),
            Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned())),
            Problem::Stopped,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            words,
            [
                "Sniffer couldn't find your AppData folders: Element not found.",
                "Another Sniffer is using your storage. Close it and try again.",
                "A newer Sniffer saved this storage, in layout 2; this one knows up to layout 1, so it leaves the file as it is.",
                "A list needs a name.",
                "That peer isn't on that list.",
                "That hide rule already exists.",
                "There is no such hide rule.",
                "Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.",
                "Sniffer couldn't use its storage: disk I/O error",
                "Sniffer couldn't use its storage: permission denied",
                "Sniffer couldn't use its storage: Sniffer.sqlite holds another program's data",
                "Sniffer's storage service stopped.",
            ]
        );
    }

    #[test]
    fn an_edit_failure_reads_like_a_storage_failure() {
        assert_eq!(
            Problem::from(EditError::Failed("disk I/O error".to_owned())),
            Problem::Failed(ProblemFailure::Refused("disk I/O error".to_owned()))
        );
        assert_eq!(
            Problem::Edit(EditError::Failed("disk I/O error".to_owned())).to_string(),
            "Sniffer couldn't use its storage: disk I/O error"
        );
    }

    #[test]
    fn a_packet_after_a_failed_save_leaves_the_problem_standing() {
        let scratch = Scratch::new("service-failed-save");
        let folders = folders(&scratch);
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute("DROP TABLE joins;")
            .expect("a broken file");
        drop(database);
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel::<Sink<Event>>();
        let watching = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                sender
                    .send(mailbox.sink(|event| event))
                    .expect("the test takes the sink");
                StorageService::new(publisher, Ok(folders))
            },
        )
        .expect("the storage service starts");
        let events = receiver.recv().expect("a sink");
        let run = crate::storage::history::tests::real_run();
        let packet = || Event::Datagram {
            datagram: datagram_at(FRIEND, Direction::Sent, 10),
            is_join_start: false,
        };
        assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
        assert!(events.has_delivered(packet()));
        assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
            run: run.number,
            statistics: None,
        }))));
        assert!(has_settled_within(
            &changes,
            &watching,
            Duration::from_secs(1),
            |stored| matches!(stored.history_problem.clone(), Some(Problem::Failed(_)))
        ));
        assert!(events.has_delivered(packet()));
        assert!(matches!(
            watching.read(|stored| stored.history_problem.clone()),
            Some(Problem::Failed(_))
        ));
        assert!(watching.stop().is_ok());
    }

    #[test]
    fn a_resumed_capture_keeps_a_failed_history_save_visible() {
        let scratch = Scratch::new("service-resumed-history");
        let folders = folders(&scratch);
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
        drop(database);
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel::<Sink<Event>>();
        let watching = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                sender
                    .send(mailbox.sink(|event| event))
                    .expect("the test takes the sink");
                StorageService::new(publisher, Ok(folders))
            },
        )
        .expect("the storage service starts");
        let events = receiver.recv().expect("a sink");
        let run = crate::storage::history::tests::real_run();
        assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
        assert!(events.has_delivered(Event::Datagram {
            datagram: datagram_at(FRIEND, Direction::Sent, 100),
            is_join_start: false,
        }));
        assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
            run: run.number,
            statistics: None,
        }))));
        assert!(is_done_within(
            &changes,
            Duration::from_secs(1),
            || matches!(
                watching.read(|stored| stored.history_problem.clone()),
                Some(Problem::Failed(_))
            )
        ));
        assert!(events.has_delivered(Event::Feed(Feed::Resumed(run))));
        assert!(changes.has_woken_within(Duration::from_secs(1)));
        assert!(matches!(
            watching.read(|stored| stored.history_problem.clone()),
            Some(Problem::Failed(_))
        ));
        assert!(watching.stop().is_ok());
    }

    #[test]
    fn stop_saves_every_packet_the_capture_already_fed() {
        let scratch = Scratch::new("service-stop");
        let count = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits");
        let datagrams = (0..count)
            .map(|index| crate::datagram::Datagram {
                ports: crate::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: Ipv4Addr::from(0x0A00_0000 + index).into(),
                reading: crate::datagram::AddressReading::Ipv4Header,
                local: Ipv4Addr::new(192, 168, 18, 17).into(),
                hardware: None,
                direction: Direction::Sent,
                bytes: 60,
                time: std::time::SystemTime::now(),
            })
            .collect();
        let watching = sniffer(Ok(folders(&scratch)), TestCapture::delivering(datagrams));
        let (release, gate) = mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let busy = StorageReply::to(Sink::new(move |_| {
            gate.lock().is_ok_and(|gate| gate.recv().is_ok())
        }));
        assert!(
            watching
                .storage
                .has_sent(Command::History(Query::Everyone, busy))
        );
        assert!(watching.capture.has_sent(CaptureCommand::start()));
        assert!(is_done_within(
            &watching.changes,
            Duration::from_secs(60),
            || watching.capture.read(|capturing| capturing.peers().count())
                == crate::peers::PEER_LIMIT
        ));
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            release.send(())
        });
        assert!(watching.stop().is_ok());
        assert!(releasing.join().is_ok_and(|released| released.is_ok()));
        let again = sniffer(Ok(folders(&scratch)), TestCapture::opened());
        let everyone = ask(&again.storage, |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(everyone.len(), crate::peers::PEER_LIMIT);
    }

    #[test]
    fn stop_says_when_the_last_save_failed() {
        let scratch = Scratch::new("service-final-save");
        let folders = folders(&scratch);
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
        drop(database);
        let watching = sniffer(
            Ok(folders),
            TestCapture::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
        );
        assert!(watching.capture.has_sent(CaptureCommand::start()));
        assert!(is_done_within(
            &watching.changes,
            Duration::from_secs(1),
            || {
                watching
                    .capture
                    .read(|capturing| capturing.peers().count() == 1)
            }
        ));
        assert!(matches!(
            watching.stop(),
            Err(StopError::Save(Problem::Failed(_)))
        ));
    }

    #[test]
    fn stop_says_when_the_capture_had_panicked() {
        let scratch = Scratch::new("service-panicked");
        let broken = sniffer(Ok(folders(&scratch)), TestCapture::panicking());
        assert!(broken.capture.has_sent(CaptureCommand::start()));
        assert!(is_done_within(
            &broken.changes,
            Duration::from_secs(1),
            || !broken.capture.is_running()
        ));
        assert!(broken.stop().is_err());
    }
}
