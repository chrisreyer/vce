//! Integration tests for the Engine (spec §5, §12, §45, §52).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use engine::{
    AuthorizationData, AuthorizationPolicy, AuthorizationRequest, AuthorizationResult,
    CreateOptions, Engine, Error, EventType, MetadataPatch, MetadataValue, Name, Timestamp,
    VirtualPath,
};

fn new_engine() -> Arc<Engine> {
    Arc::new(Engine::default())
}

fn name(value: &str) -> Name {
    Name::new(value).expect("valid name")
}

/// A policy that denies everything.
#[derive(Default)]
struct DenyAll;

impl AuthorizationPolicy for DenyAll {
    fn authorize(&self, _request: &AuthorizationRequest<'_>) -> AuthorizationResult {
        AuthorizationResult::Denied {
            reason: Some("denied by test policy".to_owned()),
        }
    }
}

// ----------------------------------------------------------------------
// Object model and filesystem (spec §5, §6)
// ----------------------------------------------------------------------

#[test]
fn root_is_a_directory() {
    let engine = new_engine();
    let root = engine.root();
    assert!(engine.exists(root));
    assert_eq!(engine.metadata(None, root).unwrap().name().as_str(), "/");
    assert!(engine.list(None, root).unwrap().is_empty());
}

#[test]
fn create_and_lookup_roundtrip() {
    let engine = new_engine();
    let root = engine.root();
    let path = "/usr/bin/ls".parse::<VirtualPath>().unwrap();

    let usr = engine.create_directory(None, root, name("usr")).unwrap();
    let bin = engine.create_directory(None, usr, name("bin")).unwrap();
    let ls = engine
        .create_file(None, bin, name("ls"), Some(b"#!/bin/sh\n".to_vec()))
        .unwrap();

    assert_eq!(engine.lookup(None, &path).unwrap(), ls);
    assert_eq!(engine.read(None, ls).unwrap().unwrap(), b"#!/bin/sh\n");
    assert_eq!(engine.list(None, usr).unwrap(), vec![(name("bin"), bin)]);
}

#[test]
fn identity_survives_move() {
    let engine = new_engine();
    let root = engine.root();
    let home = engine.create_directory(None, root, name("home")).unwrap();
    let rey = engine.create_directory(None, home, name("rey")).unwrap();
    let usr = engine.create_directory(None, root, name("usr")).unwrap();

    let ls = engine.create_file(None, usr, name("ls"), None).unwrap();
    let metadata_before = engine.metadata(None, ls).unwrap();

    engine
        .move_object(None, ls, rey, Some(name("my_ls")))
        .unwrap();

    let new_path = "/home/rey/my_ls".parse::<VirtualPath>().unwrap();
    let old_path = "/usr/bin/ls".parse::<VirtualPath>().unwrap();
    assert_eq!(
        engine.lookup(None, &new_path).unwrap(),
        ls,
        "the moved object must keep its identity"
    );
    assert!(matches!(
        engine.lookup(None, &old_path),
        Err(Error::PathNotFound(_))
    ));
    let metadata_after = engine.metadata(None, ls).unwrap();
    assert_eq!(metadata_after.name().as_str(), "my_ls");
    assert_eq!(metadata_after.created(), metadata_before.created());
    assert_eq!(metadata_after.modified(), metadata_before.modified());
    assert_eq!(metadata_after.accessed(), metadata_before.accessed());
    assert_eq!(metadata_after.owner(), metadata_before.owner());
}

#[test]
fn move_rejects_cycles() {
    let engine = new_engine();
    let root = engine.root();
    let a = engine.create_directory(None, root, name("a")).unwrap();
    let b = engine.create_directory(None, a, name("b")).unwrap();

    assert!(matches!(
        engine.move_object(None, a, b, None),
        Err(Error::CyclicMove(_))
    ));
    assert!(matches!(
        engine.move_object(None, a, a, None),
        Err(Error::CyclicMove(_))
    ));
}

#[test]
fn move_rejects_name_conflicts() {
    let engine = new_engine();
    let root = engine.root();
    let dir = engine.create_directory(None, root, name("dir")).unwrap();
    engine.create_file(None, dir, name("a"), None).unwrap();
    let b = engine.create_file(None, dir, name("b"), None).unwrap();

    assert!(matches!(
        engine.move_object(None, b, dir, Some(name("a"))),
        Err(Error::NameAlreadyExists { .. })
    ));
}

#[test]
fn root_cannot_be_moved_or_deleted() {
    let engine = new_engine();
    let root = engine.root();
    assert!(matches!(
        engine.move_object(None, root, root, None),
        Err(Error::RootMove)
    ));
    assert!(matches!(engine.delete(None, root), Err(Error::RootDelete)));
}

#[test]
fn copy_is_deep_and_independent() {
    let engine = new_engine();
    let root = engine.root();
    let src = engine.create_directory(None, root, name("src")).unwrap();
    let file = engine
        .create_file(None, src, name("data.txt"), Some(b"hello".to_vec()))
        .unwrap();
    let backup = engine.create_directory(None, root, name("backup")).unwrap();

    let copy = engine
        .copy_object(None, src, backup, name("src_copy"))
        .unwrap();
    let copy_file = engine
        .lookup(
            None,
            &"/backup/src_copy/data.txt".parse::<VirtualPath>().unwrap(),
        )
        .unwrap();

    assert_ne!(copy, src);
    assert_ne!(copy_file, file);
    assert_eq!(engine.read(None, copy_file).unwrap().unwrap(), b"hello");

    engine.write(None, copy_file, b"changed".to_vec()).unwrap();
    assert_eq!(engine.read(None, file).unwrap().unwrap(), b"hello");
}

#[test]
fn copy_into_own_subtree_is_rejected() {
    let engine = new_engine();
    let root = engine.root();
    let a = engine.create_directory(None, root, name("a")).unwrap();
    let b = engine.create_directory(None, a, name("b")).unwrap();

    assert!(matches!(
        engine.copy_object(None, a, a, name("a2")),
        Err(Error::CyclicCopy(_))
    ));
    assert!(matches!(
        engine.copy_object(None, a, b, name("a2")),
        Err(Error::CyclicCopy(_))
    ));
}

#[test]
fn delete_removes_subtree_deepest_first() {
    let engine = new_engine();
    let root = engine.root();
    let dir = engine.create_directory(None, root, name("dir")).unwrap();
    let file = engine.create_file(None, dir, name("f"), None).unwrap();
    let nested = engine.create_directory(None, dir, name("nested")).unwrap();
    let leaf = engine
        .create_file(None, nested, name("leaf"), None)
        .unwrap();

    let deleted: Arc<std::sync::Mutex<Vec<engine::ObjectId>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let deleted_clone = Arc::clone(&deleted);
    engine.subscribe(EventType::ObjectDeleted, move |event| {
        deleted_clone.lock().unwrap().push(event.object);
    });

    engine.delete(None, dir).unwrap();

    assert!(!engine.exists(dir));
    assert!(!engine.exists(file));
    assert!(!engine.exists(nested));
    assert!(!engine.exists(leaf));
    let order = deleted.lock().unwrap();
    assert_eq!(&*order, &[file, leaf, nested, dir]);
}

#[test]
fn duplicate_names_are_rejected() {
    let engine = new_engine();
    let root = engine.root();
    engine.create_file(None, root, name("a"), None).unwrap();
    assert!(matches!(
        engine.create_file(None, root, name("a"), None),
        Err(Error::NameAlreadyExists { .. })
    ));
}

#[test]
fn metadata_only_files_report_declared_size() {
    let engine = new_engine();
    let root = engine.root();
    let opaque = engine
        .create_file(None, root, name("opaque.bundle"), None)
        .unwrap();
    engine
        .update_metadata(
            None,
            opaque,
            &MetadataPatch {
                declared_size: Some(Some(4096)),
                ..MetadataPatch::default()
            },
        )
        .unwrap();
    assert_eq!(engine.size(None, opaque).unwrap(), 4096);

    engine.write(None, opaque, vec![1, 2, 3]).unwrap();
    assert_eq!(engine.size(None, opaque).unwrap(), 3);
}

// ----------------------------------------------------------------------
// Events (spec §12, §45)
// ----------------------------------------------------------------------

#[test]
fn events_fire_synchronously_before_the_mutation_returns() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine
        .create_file(None, root, name("file.txt"), None)
        .unwrap();
    let report = engine
        .create_file(None, root, name("SCORING_REPORT"), None)
        .unwrap();

    let engine_clone = Arc::clone(&engine);
    engine.subscribe(EventType::ObjectWritten, move |event| {
        if event.object == file {
            engine_clone
                .write(
                    None,
                    report,
                    format!("scored after {:?}", event.event_type).into_bytes(),
                )
                .unwrap();
        }
    });

    engine.write(None, file, b"new contents".to_vec()).unwrap();

    let report_contents = engine.read(None, report).unwrap().unwrap();
    assert_eq!(report_contents, b"scored after ObjectWritten");
}

#[test]
fn subscribing_during_dispatch_does_not_deadlock() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine.create_file(None, root, name("a.txt"), None).unwrap();

    let engine_clone = Arc::clone(&engine);
    engine.subscribe(EventType::ObjectWritten, move |_| {
        engine_clone.subscribe(EventType::ObjectWritten, |_| {});
    });

    engine.write(None, file, vec![1]).unwrap();
    assert_eq!(engine.subscribe(EventType::ObjectCreated, |_| {}).get(), 3);
}

#[test]
fn read_emits_object_read_events() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine
        .create_file(None, root, name("f"), Some(b"x".to_vec()))
        .unwrap();

    let reads = Arc::new(AtomicUsize::new(0));
    let reads_clone = Arc::clone(&reads);
    engine.subscribe(EventType::ObjectRead, move |_| {
        reads_clone.fetch_add(1, Ordering::Relaxed);
    });

    engine.read(None, file).unwrap();
    engine.read(None, file).unwrap();
    assert_eq!(reads.load(Ordering::Relaxed), 2);
}

#[test]
fn unsubscribing_stops_events() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine.create_file(None, root, name("f"), None).unwrap();

    let writes = Arc::new(AtomicUsize::new(0));
    let writes_clone = Arc::clone(&writes);
    let subscription = engine.subscribe(EventType::ObjectWritten, move |_| {
        writes_clone.fetch_add(1, Ordering::Relaxed);
    });

    engine.write(None, file, vec![1]).unwrap();
    engine.unsubscribe(subscription);
    engine.write(None, file, vec![2]).unwrap();
    assert_eq!(writes.load(Ordering::Relaxed), 1);
}

#[test]
fn metadata_events_fire_for_patches() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine.create_file(None, root, name("f"), None).unwrap();

    let owner_events = Arc::new(AtomicUsize::new(0));
    let owner_events_clone = Arc::clone(&owner_events);
    engine.subscribe(EventType::OwnerChanged, move |_| {
        owner_events_clone.fetch_add(1, Ordering::Relaxed);
    });

    engine
        .set_owner(None, file, Some(engine::ActorId::new(1000)))
        .unwrap();
    assert_eq!(owner_events.load(Ordering::Relaxed), 1);
    assert_eq!(
        engine.metadata(None, file).unwrap().owner(),
        Some(engine::ActorId::new(1000))
    );

    engine
        .update_metadata(
            None,
            file,
            &MetadataPatch {
                version: Some(Some("1.0".to_owned())),
                extensions: [(
                    "kind".to_owned(),
                    Some(MetadataValue::String("bundle".to_owned())),
                )]
                .into(),
                ..MetadataPatch::default()
            },
        )
        .unwrap();
    let metadata = engine.metadata(None, file).unwrap();
    assert_eq!(metadata.version(), Some("1.0"));
    assert_eq!(
        metadata.extension("kind"),
        Some(&MetadataValue::String("bundle".to_owned()))
    );
}

// ----------------------------------------------------------------------
// Authorization (spec §10)
// ----------------------------------------------------------------------

#[test]
fn denied_operations_fail_without_mutating_state() {
    let engine = Arc::new(Engine::with_virtual_clock(Box::new(DenyAll)));
    let root = engine.root();

    let events = Arc::new(AtomicUsize::new(0));
    let events_clone = Arc::clone(&events);
    engine.subscribe(None, move |_| {
        events_clone.fetch_add(1, Ordering::Relaxed);
    });

    let denied: Vec<Result<(), Error>> = vec![
        engine.create_file(None, root, name("f"), None).map(|_| ()),
        engine.create_directory(None, root, name("d")).map(|_| ()),
        engine.read(None, root).map(|_| ()),
        engine.metadata(None, root).map(|_| ()),
        engine.delete(None, root).map(|_| ()),
    ];
    for result in denied {
        assert!(matches!(result, Err(Error::NotAuthorized { .. })));
    }
    assert_eq!(events.load(Ordering::Relaxed), 0);
}

#[test]
fn change_owner_is_a_distinct_operation() {
    struct NoOwnerChanges;
    impl AuthorizationPolicy for NoOwnerChanges {
        fn authorize(&self, request: &AuthorizationRequest<'_>) -> AuthorizationResult {
            match request.operation {
                engine::Operation::ChangeOwner => AuthorizationResult::Denied {
                    reason: Some("owner changes forbidden".to_owned()),
                },
                _ => AuthorizationResult::Allowed,
            }
        }
    }

    let engine = Arc::new(Engine::with_virtual_clock(Box::new(NoOwnerChanges)));
    let root = engine.root();
    let file = engine.create_file(None, root, name("f"), None).unwrap();

    let owner_change = engine.set_owner(None, file, Some(engine::ActorId::new(7)));
    assert!(matches!(owner_change, Err(Error::NotAuthorized { .. })));

    let metadata_change = engine.touch(None, file);
    assert!(metadata_change.is_ok());
}

#[test]
fn create_with_options_sets_owner_and_authorization_atomically() {
    let engine = new_engine();
    let root = engine.root();
    let options = CreateOptions {
        owner: Some(engine::ActorId::new(501)),
        authorization: {
            let mut data = AuthorizationData::new();
            data.insert("mode", "755");
            data
        },
    };
    let file = engine
        .create_file_with_options(None, root, name("f"), Some(b"x".to_vec()), options)
        .unwrap();

    let metadata = engine.metadata(None, file).unwrap();
    assert_eq!(metadata.owner(), Some(engine::ActorId::new(501)));
    assert_eq!(metadata.authorization().get("mode"), Some("755"));
}

#[test]
fn create_with_options_is_authorization_checked_like_create() {
    let engine = Arc::new(Engine::with_virtual_clock(Box::new(DenyAll)));
    let result = engine.create_directory_with_options(
        None,
        engine.root(),
        name("d"),
        CreateOptions::default(),
    );
    assert!(matches!(result, Err(Error::NotAuthorized { .. })));
}

#[test]
fn copy_events_carry_the_source() {
    let engine = new_engine();
    let root = engine.root();
    let dir = engine.create_directory(None, root, name("dir")).unwrap();
    engine.create_file(None, dir, name("f"), None).unwrap();

    let copies: Arc<std::sync::Mutex<Vec<engine::ObjectEvent>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let copies_clone = Arc::clone(&copies);
    engine.subscribe(EventType::ObjectCopied, move |event| {
        copies_clone.lock().unwrap().push(event.clone());
    });

    let backup = engine.create_directory(None, root, name("backup")).unwrap();
    engine
        .copy_object(None, dir, backup, name("dir_copy"))
        .unwrap();

    let copy_event = &copies.lock().unwrap()[0];
    assert_eq!(
        copy_event.data.get("source"),
        Some(&MetadataValue::Unsigned(dir.get()))
    );
}

// ----------------------------------------------------------------------
// Detached namespaces (spec §7)
// ----------------------------------------------------------------------

#[test]
fn detached_namespaces_are_invisible_from_the_root() {
    let engine = new_engine();
    let root = engine.root();
    let namespace = engine
        .create_detached_namespace(None, name("processes"))
        .unwrap();
    let proc = engine
        .create_file(None, namespace.id(), name("4812"), None)
        .unwrap();

    assert!(engine.exists(proc));
    assert!(matches!(
        engine.lookup(None, &"/processes/4812".parse::<VirtualPath>().unwrap()),
        Err(Error::PathNotFound(_))
    ));
    assert!(engine.list(None, root).unwrap().is_empty());

    engine.write(None, proc, b"running".to_vec()).unwrap();
    assert_eq!(engine.read(None, proc).unwrap().unwrap(), b"running");
}

#[test]
fn detach_and_attach_move_objects_between_tree_and_store() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine.create_file(None, root, name("f"), None).unwrap();
    let mnt = engine.create_directory(None, root, name("mnt")).unwrap();

    engine.detach_object(None, file).unwrap();
    assert_eq!(engine.parent(None, file).unwrap(), None);
    assert!(matches!(
        engine.lookup(None, &"/f".parse::<VirtualPath>().unwrap()),
        Err(Error::PathNotFound(_))
    ));

    engine.attach_object(None, file, mnt).unwrap();
    assert_eq!(
        engine
            .lookup(None, &"/mnt/f".parse::<VirtualPath>().unwrap())
            .unwrap(),
        file
    );
}

// ----------------------------------------------------------------------
// Time (virtual clock)
// ----------------------------------------------------------------------

#[test]
fn virtual_clock_is_frozen_until_advanced() {
    let engine = new_engine();
    let root = engine.root();

    engine.set_time(Timestamp::from_nanos(1_000));
    let file = engine.create_file(None, root, name("f"), None).unwrap();
    let created = engine.metadata(None, file).unwrap().created();
    assert_eq!(created, Timestamp::from_nanos(1_000));

    engine.advance_time(Duration::from_secs(10));
    engine.write(None, file, vec![1]).unwrap();
    let metadata = engine.metadata(None, file).unwrap();
    assert_eq!(metadata.created(), created);
    assert_eq!(metadata.modified(), Timestamp::from_nanos(10_000_001_000));
}

#[test]
fn read_does_not_update_access_time() {
    let engine = new_engine();
    let root = engine.root();
    let file = engine.create_file(None, root, name("f"), None).unwrap();

    engine.advance_time(Duration::from_secs(60));
    engine.read(None, file).unwrap();

    let metadata = engine.metadata(None, file).unwrap();
    assert_eq!(metadata.accessed(), metadata.created());
}
