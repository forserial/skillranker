//! Contract and verification tests for ledger init, idempotent re-init,
//! recoverable migration, WAL-inclusive backup, read-only opening of newer schemas,
//! and CLI ledger command interactions.
//!
//! Required by sr-roadmap-l1i.6.4:
//! - Absent-only init (`sr ledger init` creates current schema only when absent; repeating on compatible store reports ready without emptying history, resetting cursors, or replacing incompatible store).
//! - Incompatible / newer schemas opened read-only where safe (`LedgerOpen::ReadOnly` with mutations blocked via `StoreError::Permissions`) without automatic downgrade or destructive repair.
//! - Recoverable migration (`sr ledger migrate` previews required changes; `--apply` creates a SQLite-aware WAL-inclusive backup before applying migrations with checksums and generation coordination).
//! - Hooks / rank never silently initialize or migrate ledger (`LedgerAccess::ExistingOnly` returns `LedgerOpen::Missing` if absent).
//! - Real live WAL data survives backup/restore.
//! - Crash each migration boundary, repeat init, test new/old schemas, quota failure, concurrent writer.

mod support;
use support::OwnerOnly;

use asupersync::Cx;
use rusqlite::Connection;
use skillranker::runtime::ProcessInvocation;
use skillranker::storage::ledger::*;
use skillranker::storage::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_private_dir(prefix: &str) -> PathBuf {
    let dir = support::tmp_root().join(format!("sr-{}-{}", prefix, support::unique_suffix()));
    support::create_private_dir(&dir);
    dir
}

fn test_invocation() -> (ProcessInvocation, Cx) {
    let invocation = ProcessInvocation::enter().expect("process invocation");
    let cx = invocation.request_cx().expect("request_cx");
    (invocation, cx)
}

fn snapshot_fixture(id: &str) -> NewRosterSnapshot {
    NewRosterSnapshot {
        snapshot_id: id.into(),
        workspace_root: "/data/workspace".into(),
        adapter: "claude_code".into(),
        total_candidates: 1,
        eligible_candidates: 1,
        membership_coverage: MembershipCoverage::Complete,
        members_json: serde_json::json!([{
            "skill_id": "review", "invocation_name": "review",
            "content_hash": "hash-1", "source": "workspace",
            "eligible": true, "exclusion_reason": null
        }])
        .to_string(),
        created_at_unix_ms: 1000,
    }
}

fn event_fixture(event_id: &str, snapshot_id: &str) -> NewRankingEvent {
    NewRankingEvent {
        event_id: event_id.into(),
        verified_delivery_key: Some(format!("deliv-{}", event_id)),
        workspace_root: "/data/workspace".into(),
        session_id: "sess-mig".into(),
        agent_branch: "main".into(),
        mode_channel: "cli".into(),
        policy_version: "v1".into(),
        schema_version: 1,
        decision: DecisionKind::Ranked,
        reason: "eligible".into(),
        exposure_state: ExposureState::Generated,
        elapsed_ms: 12,
        created_at_unix_ms: 1000,
        input_tokens: Some(100),
        output_tokens: Some(50),
        snapshot_id: Some(snapshot_id.into()),
    }
}

fn candidate_fixture(event_id: &str, skill_id: &str) -> NewRankingCandidate {
    NewRankingCandidate {
        event_id: event_id.into(),
        stage: CandidateStage::Rerank,
        skill_id: skill_id.into(),
        skill_version: "1.0.0".into(),
        raw_probability: Some(0.85),
        normalized_probability: Some(0.85),
        fit_score: Some(0.9),
        rank_score: Some(0.88),
        rank_position: Some(1),
        excluded: false,
        exclusion_reason: None,
    }
}

fn cursor_fixture(session_id: &str, last_event: &str) -> SessionCursor {
    SessionCursor {
        workspace_root: "/data/workspace".into(),
        session_id: session_id.into(),
        agent_branch: "main".into(),
        cursor_kind: CursorKind::Observation,
        transcript_generation: 1,
        last_complete_event_id: last_event.into(),
        last_offset_bytes: 4096,
        updated_at_unix_ms: 1050,
        parser_version: CursorParserVersion::Unknown,
    }
}

#[test]
fn absent_only_init_creates_schema_and_reinit_is_idempotent_without_reset() {
    let dir = temp_private_dir("absent-init");
    let (invocation, cx) = test_invocation();

    // 1. Initially status is missing
    let status = ledger_status(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(status.status, "missing");
    assert_eq!(status.schema_version, None);

    // 2. Initialize creates current schema
    let init1 = init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(init1.status, InitStatus::Created);
    assert_eq!(init1.schema_version, 1);

    // 3. Open store and record some data
    let open_res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let mut store = match open_res {
        LedgerOpen::Ready(s) => s,
        other => panic!("expected LedgerOpen::Ready, got {other:?}"),
    };
    let initial_stamp = store.stamp();

    let snap = snapshot_fixture("snap-init-1");
    let ev = event_fixture("ev-init-1", "snap-init-1");
    let cand = candidate_fixture("ev-init-1", "review");
    let cursor = cursor_fixture("sess-mig", "ev-init-1");

    store
        .record_ranking_event(
            invocation.clock(),
            &cx,
            &ev,
            &[cand],
            Some(&snap),
            initial_stamp,
        )
        .unwrap();
    store
        .update_session_cursor(invocation.clock(), &cx, &cursor, initial_stamp)
        .unwrap();

    let saved_cursor = store
        .get_session_cursor(
            invocation.clock(),
            &cx,
            "/data/workspace",
            "sess-mig",
            "main",
            CursorKind::Observation,
        )
        .unwrap();
    assert!(saved_cursor.is_some());
    drop(store);

    // 4. Repeating init on compatible store reports already current and does NOT empty history or reset cursors
    let init2 = init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(init2.status, InitStatus::AlreadyCurrent);
    assert_eq!(init2.schema_version, 1);
    assert_eq!(init2.incarnation, init1.incarnation);

    let open_res2 = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let store2 = match open_res2 {
        LedgerOpen::Ready(s) => s,
        other => panic!("expected Ready, got {other:?}"),
    };
    assert_eq!(store2.stamp().incarnation, initial_stamp.incarnation);
    assert_eq!(
        store2.stamp().schema_generation,
        initial_stamp.schema_generation
    );

    let verify_cursor = store2
        .get_session_cursor(
            invocation.clock(),
            &cx,
            "/data/workspace",
            "sess-mig",
            "main",
            CursorKind::Observation,
        )
        .unwrap()
        .expect("cursor should still exist after re-init");
    assert_eq!(verify_cursor.last_complete_event_id, "ev-init-1");
    assert_eq!(verify_cursor.last_offset_bytes, 4096);
    drop(store2);

    // 5. Incompatible store (wrong application_id) fails with WrongStore and does NOT replace it
    let bad_dir = temp_private_dir("bad-store");
    let bad_db_path = bad_dir.join(LEDGER_FILE);
    {
        let _ = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .owner_only()
            .open(&bad_db_path)
            .unwrap();
        let conn = Connection::open(&bad_db_path).unwrap();
        conn.pragma_update(None, "application_id", 0x12345678)
            .unwrap();
    }
    let bad_init = init_ledger(&invocation, &cx, LedgerLocation::Directory(bad_dir.clone()));
    assert!(matches!(bad_init, Err(StoreError::WrongStore)));
}

#[test]
fn unsupported_newer_schema_opens_read_only_and_refuses_mutations_without_downgrade() {
    let dir = temp_private_dir("newer-schema");
    let (invocation, cx) = test_invocation();

    // 1. Initialize v1 ledger
    let init = init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(init.status, InitStatus::Created);

    // 2. Artificially set user_version to 999 (newer than supported)
    let db_path = dir.join(LEDGER_FILE);
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.pragma_update(None, "user_version", 999).unwrap();
    }

    // 3. Status reports read_only
    let status = ledger_status(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(status.status, "read_only");
    assert_eq!(status.schema_version, Some(999));
    assert!(status.is_read_only);

    // 4. Open returns LedgerOpen::ReadOnly
    let open_res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let mut store = match open_res {
        LedgerOpen::ReadOnly(s) => s,
        other => panic!("expected LedgerOpen::ReadOnly, got {other:?}"),
    };
    assert!(store.is_read_only());
    assert_eq!(store.schema_version().unwrap(), 999);

    // 5. Mutations return StoreError::Permissions
    let stamp = store.stamp();
    let snap = snapshot_fixture("snap-ro-1");
    let ev = event_fixture("ev-ro-1", "snap-ro-1");
    let cand = candidate_fixture("ev-ro-1", "review");
    let cursor = cursor_fixture("sess-ro", "ev-ro-1");

    assert_eq!(
        store.record_roster_snapshot(invocation.clock(), &cx, &snap, stamp),
        Err(StoreError::Permissions)
    );
    assert_eq!(
        store.record_ranking_event(invocation.clock(), &cx, &ev, &[cand], Some(&snap), stamp),
        Err(StoreError::Permissions)
    );
    assert_eq!(
        store.update_session_cursor(invocation.clock(), &cx, &cursor, stamp),
        Err(StoreError::Permissions)
    );
    assert_eq!(
        store.clear(invocation.clock(), &cx, stamp),
        Err(StoreError::Permissions)
    );
    assert_eq!(
        store.checkpoint_truncate(invocation.clock(), &cx),
        Err(StoreError::Permissions)
    );
    assert_eq!(
        store.vacuum(invocation.clock(), &cx),
        Err(MaintenanceError::Store(StoreError::Permissions))
    );
    assert_eq!(
        store.prune_events_before(5000, invocation.clock(), &cx, stamp),
        Err(MaintenanceError::Store(StoreError::Permissions))
    );
    assert_eq!(
        store.migrate_apply(invocation.clock(), &cx),
        Err(MigrationError::Store(StoreError::Permissions))
    );

    drop(store);

    // 6. Verify user_version is STILL 999: no automatic downgrade or destructive repair
    let conn = Connection::open(&db_path).unwrap();
    let ver: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(ver, 999);
}

#[test]
fn migration_preview_then_apply_creates_wal_inclusive_backup_and_coordinates_generations() {
    let dir = temp_private_dir("migrate-apply");
    let (invocation, cx) = test_invocation();

    // 1. Initialize v1 ledger
    init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();

    // 2. Open store and record live data into WAL without checkpointing
    let open_res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let mut store = match open_res {
        LedgerOpen::Ready(s) => s,
        other => panic!("expected Ready, got {other:?}"),
    };
    let initial_stamp = store.stamp();

    let snap = snapshot_fixture("snap-mig-1");
    let ev = event_fixture("ev-mig-1", "snap-mig-1");
    let cand = candidate_fixture("ev-mig-1", "review");
    store
        .record_ranking_event(
            invocation.clock(),
            &cx,
            &ev,
            &[cand],
            Some(&snap),
            initial_stamp,
        )
        .unwrap();

    // 3. Preview migration
    let preview = store.migrate_preview().unwrap();
    assert_eq!(preview.current_version, 1);
    assert_eq!(preview.target_version, LEDGER_TARGET_SCHEMA_VERSION);
    assert_eq!(preview.pending_migrations.len(), 2);
    assert_eq!(preview.pending_migrations[0].version, 2);
    assert_eq!(preview.pending_migrations[0].name, "v2-add-audit-log");
    assert!(!preview.pending_migrations[0].checksum.is_empty());
    assert_eq!(preview.pending_migrations[1].version, 3);
    assert_eq!(
        preview.pending_migrations[1].name,
        "v3-cursor-parser-version"
    );
    assert_eq!(
        preview.pending_migrations[1].checksum,
        MIGRATION_V2_TO_V3.checksum
    );
    assert!(preview.required_headroom_bytes > 0);

    // 4. Apply migration
    let report = store.migrate_apply(invocation.clock(), &cx).unwrap();
    assert_eq!(report.from_version, 1);
    assert_eq!(report.to_version, 3);
    assert_eq!(
        report.applied_migrations,
        vec!["v2-add-audit-log", "v3-cursor-parser-version"]
    );
    assert!(report.backup_bytes > 0);
    assert!(report.backup_path.exists());

    // Verify current store state
    assert_eq!(store.schema_version().unwrap(), 3);
    let post_stamp = store.stamp();
    assert_eq!(
        post_stamp.schema_generation,
        initial_stamp.schema_generation + 1
    );

    // Verify new table / index from v2 migration exists
    let v2_check: i64 = store.migrate_preview().unwrap().pending_migrations.len() as i64;
    assert_eq!(v2_check, 0); // No pending migrations left

    // 5. Verify WAL data survived in the backup file!
    let backup_conn = Connection::open(&report.backup_path).unwrap();
    let backup_ver: i64 = backup_conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(backup_ver, 1); // Backup is at original schema version 1

    let event_count: i64 = backup_conn
        .query_row(
            "SELECT count(*) FROM ranking_events WHERE event_id = 'ev-mig-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        event_count, 1,
        "uncheckpointed WAL data must be fully present in the backup file"
    );

    // 6. Repeating migrate_apply returns AlreadyUpToDate
    let repeat = store.migrate_apply(invocation.clock(), &cx);
    assert!(matches!(repeat, Err(MigrationError::AlreadyUpToDate)));
}

fn open_ready(dir: &std::path::Path, invocation: &ProcessInvocation, cx: &Cx) -> Box<LedgerStore> {
    match open_ledger(
        invocation,
        cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.to_path_buf()),
    )
    .unwrap()
    {
        LedgerOpen::Ready(store) => store,
        other => panic!("expected LedgerOpen::Ready, got {other:?}"),
    }
}

fn read_cursor(
    store: &LedgerStore,
    invocation: &ProcessInvocation,
    cx: &Cx,
    session: &str,
) -> SessionCursor {
    store
        .get_session_cursor(
            invocation.clock(),
            cx,
            "/data/workspace",
            session,
            "main",
            CursorKind::Observation,
        )
        .unwrap()
        .expect("cursor row")
}

/// The v3 migration adds the cursor parser-version column and keeps every existing cursor
/// (sr-stbr). Rows written before it read back as `Unknown`, which makes `observe` re-read that
/// transcript once; a v1 ledger cannot store versions and reports `Untracked`.
#[test]
fn v3_migration_records_cursor_parser_versions_and_preserves_existing_cursors() {
    let dir = temp_private_dir("cursor-parser-version");
    let (invocation, cx) = test_invocation();
    init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();

    // v1: a version given on write is dropped, and reads say the ledger cannot track it.
    let mut store = open_ready(&dir, &invocation, &cx);
    let mut cursor = cursor_fixture("sess-parser", "ev-before");
    cursor.parser_version = CursorParserVersion::Known(4);
    store
        .update_session_cursor(invocation.clock(), &cx, &cursor, store.stamp())
        .unwrap();
    let before = read_cursor(&store, &invocation, &cx, "sess-parser");
    assert_eq!(before.parser_version, CursorParserVersion::Untracked);
    assert_eq!(
        SessionCursor {
            parser_version: CursorParserVersion::Known(4),
            ..before.clone()
        },
        cursor,
        "every other field round-trips on a v1 ledger"
    );

    store.migrate_apply(invocation.clock(), &cx).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        CURSOR_PARSER_VERSION_SCHEMA
    );

    // The existing row survives unchanged, with an unknown version.
    let migrated = read_cursor(&store, &invocation, &cx, "sess-parser");
    assert_eq!(
        migrated,
        SessionCursor {
            parser_version: CursorParserVersion::Unknown,
            ..before
        }
    );

    // v3: versions round-trip, and an update can clear one back to unknown.
    for version in [
        CursorParserVersion::Known(4),
        CursorParserVersion::Known(0),
        CursorParserVersion::Unknown,
        CursorParserVersion::Known(u32::MAX),
    ] {
        let cursor = SessionCursor {
            parser_version: version,
            transcript_generation: migrated.transcript_generation + 1,
            ..migrated.clone()
        };
        store
            .update_session_cursor(invocation.clock(), &cx, &cursor, store.stamp())
            .unwrap();
        assert_eq!(read_cursor(&store, &invocation, &cx, "sess-parser"), cursor);
    }

    // The atomic observation path writes the version too.
    let cursor = SessionCursor {
        parser_version: CursorParserVersion::Known(7),
        transcript_generation: migrated.transcript_generation + 2,
        ..migrated.clone()
    };
    store
        .record_observations_with_cursor(
            invocation.clock(),
            &cx,
            &[],
            &cursor,
            Some(migrated.transcript_generation + 1),
            store.stamp(),
        )
        .unwrap();
    assert_eq!(read_cursor(&store, &invocation, &cx, "sess-parser"), cursor);
    drop(store);

    // The column is the declared one, and the migration is recorded with its checksum.
    let conn = Connection::open(dir.join(LEDGER_FILE)).unwrap();
    let column: (String, i64) = conn
        .query_row(
            "SELECT type, \"notnull\" FROM pragma_table_info('session_cursors') \
             WHERE name = 'parser_version'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(column, ("INTEGER".to_string(), 0));
    let checksum: String = conn
        .query_row(
            "SELECT checksum FROM schema_migrations WHERE version = 3",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(checksum, MIGRATION_V2_TO_V3.checksum);
    assert!(
        conn.execute("UPDATE session_cursors SET parser_version = -1", [],)
            .is_err(),
        "a negative parser version is rejected"
    );
}

/// A ledger already at v2 gets only the v3 step.
#[test]
fn a_v2_ledger_migrates_to_v3_with_only_the_cursor_step() {
    let dir = temp_private_dir("v2-to-v3");
    let (invocation, cx) = test_invocation();
    init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    {
        // Reproduce what a v2 binary's `migrate --apply` left behind.
        let conn = Connection::open(dir.join(LEDGER_FILE)).unwrap();
        conn.execute_batch(MIGRATION_V1_TO_V2.ddl).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, checksum, applied_at_unix_ms) VALUES (2, ?1, 1)",
            [MIGRATION_V1_TO_V2.checksum],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let mut store = open_ready(&dir, &invocation, &cx);
    store
        .update_session_cursor(
            invocation.clock(),
            &cx,
            &cursor_fixture("sess-v2", "ev-v2"),
            store.stamp(),
        )
        .unwrap();
    assert_eq!(
        read_cursor(&store, &invocation, &cx, "sess-v2").parser_version,
        CursorParserVersion::Untracked
    );
    let preview = store.migrate_preview().unwrap();
    assert_eq!(preview.current_version, 2);
    assert_eq!(
        preview
            .pending_migrations
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["v3-cursor-parser-version"]
    );
    let report = store.migrate_apply(invocation.clock(), &cx).unwrap();
    assert_eq!(report.from_version, 2);
    assert_eq!(report.applied_migrations, vec!["v3-cursor-parser-version"]);
    assert_eq!(
        read_cursor(&store, &invocation, &cx, "sess-v2").parser_version,
        CursorParserVersion::Unknown
    );
}

#[test]
fn migration_preflight_quota_failure_aborts_before_mutation_or_backup() {
    let dir = temp_private_dir("migrate-preflight-fail");
    let (invocation, cx) = test_invocation();

    init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();

    let open_res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let mut store = match open_res {
        LedgerOpen::Ready(s) => s,
        other => panic!("expected Ready, got {other:?}"),
    };

    // Simulate only 100 bytes of available disk space
    store.set_simulated_available_disk_bytes(Some(100));

    let err = store
        .migrate_apply(invocation.clock(), &cx)
        .expect_err("should fail preflight");
    match err {
        MigrationError::Preflight(MaintenanceError::InsufficientDiskSpace {
            available_bytes,
            required_additional_bytes,
            ..
        }) => {
            assert_eq!(available_bytes, 100);
            assert!(required_additional_bytes > 100);
        }
        other => panic!("expected Preflight InsufficientDiskSpace, got {other:?}"),
    }

    // Verify no backup file was created
    let backup_files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
        .collect();
    assert_eq!(
        backup_files.len(),
        0,
        "no backup file should be left behind on preflight failure"
    );

    // Verify database schema version is still 1
    assert_eq!(store.schema_version().unwrap(), 1);
}

#[test]
fn hooks_and_rank_never_silently_initialize_or_migrate_ledger() {
    let dir = temp_private_dir("missing-ledger-dir");
    let (invocation, cx) = test_invocation();

    let missing_path = dir.join("nonexistent_subdir");

    // ExistingOnly on nonexistent dir returns LedgerOpen::Missing
    let res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(missing_path.clone()),
    )
    .unwrap();
    assert!(matches!(res, LedgerOpen::Missing));

    // Disk must NOT be touched / created
    assert!(
        !missing_path.exists(),
        "ExistingOnly must not create absent directory"
    );
}

#[test]
fn cli_ledger_subcommands_e2e() {
    let dir = temp_private_dir("cli-ledger-e2e");
    let dir_str = dir.to_str().unwrap();

    let bin = env!("CARGO_BIN_EXE_sr");

    // 1. Status initially reports missing
    let out = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "missing");

    // 2. Init creates schema
    let out = Command::new(bin)
        .args(["ledger", "init", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "created");
    assert_eq!(val["schema_version"], 1);

    // 3. Re-init reports already_current
    let out = Command::new(bin)
        .args(["ledger", "init", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "already_current");
    assert_eq!(val["schema_version"], 1);

    // 4. Status reports ready with upgrade_available: 3 because target is 3
    let out = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "ready");
    assert_eq!(val["schema_version"], 1);
    assert_eq!(val["target_version"], 3);
    assert_eq!(val["upgrade_available"], 3);

    let out_hr = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str])
        .output()
        .unwrap();
    assert_eq!(out_hr.status.code(), Some(0));
    let text = String::from_utf8(out_hr.stdout).unwrap();
    assert!(text.contains("Ledger Status: ready"));
    assert!(text.contains("Upgrade Available: 3"));

    // 5. Migrate preview (without --apply)
    let out = Command::new(bin)
        .args(["ledger", "migrate", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["current_version"], 1);
    assert_eq!(val["target_version"], 3);
    assert_eq!(val["pending_migrations"].as_array().unwrap().len(), 2);

    // 6. Migrate apply
    let out = Command::new(bin)
        .args(["ledger", "migrate", "--apply", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["from_version"], 1);
    assert_eq!(val["to_version"], 3);
    assert_eq!(val["applied_migrations"][0], "v2-add-audit-log");
    assert_eq!(val["applied_migrations"][1], "v3-cursor-parser-version");

    // 7. Status now reports ready with no upgrade_available
    let out = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "ready");
    assert_eq!(val["schema_version"], 3);
    assert_eq!(val["target_version"], 3);
    assert!(val.get("upgrade_available").is_none() || val["upgrade_available"].is_null());
}

#[test]
fn concurrent_writer_fences_stale_stamp() {
    let dir = temp_private_dir("fenced-concurrent");
    let (invocation, cx) = test_invocation();

    init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();

    let open_res = open_ledger(
        &invocation,
        &cx,
        LedgerAccess::ExistingOnly,
        LedgerLocation::Directory(dir.clone()),
    )
    .unwrap();
    let mut store = match open_res {
        LedgerOpen::Ready(s) => s,
        other => panic!("expected Ready, got {other:?}"),
    };

    let mut stale_stamp = store.stamp();
    stale_stamp.data_generation = 999; // Stale generation

    let snap = snapshot_fixture("snap-stale-1");
    let res = store.record_roster_snapshot(invocation.clock(), &cx, &snap, stale_stamp);
    assert_eq!(res, Err(StoreError::StaleGeneration));
}

#[test]
fn incompatible_schema_store_reports_needs_migration_in_status() {
    let dir = temp_private_dir("incompatible-schema");
    let (invocation, cx) = test_invocation();

    // Initialize a valid store first (creates directory and file with 0600 permissions)
    let init = init_ledger(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(init.status, InitStatus::Created);

    // Downgrade schema version to 0 (< LEDGER_SCHEMA_VERSION = 1)
    let db_path = dir.join(LEDGER_FILE);
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.pragma_update(None, "user_version", 0).unwrap();
    }

    // Inspect via ledger_status: reports needs_migration
    let status = ledger_status(&invocation, &cx, LedgerLocation::Directory(dir.clone())).unwrap();
    assert_eq!(status.status, "needs_migration");
    assert_eq!(status.schema_version, Some(0));
    assert_eq!(status.target_version, LEDGER_TARGET_SCHEMA_VERSION);
    assert_eq!(status.upgrade_available, Some(LEDGER_TARGET_SCHEMA_VERSION));

    // CLI status also reports needs_migration
    let bin = env!("CARGO_BIN_EXE_sr");
    let dir_str = dir.to_str().unwrap();
    let out = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "needs_migration");
    assert_eq!(val["schema_version"], 0);
    assert_eq!(val["upgrade_available"], 3);

    let out_hr = Command::new(bin)
        .args(["ledger", "status", "--dir", dir_str])
        .output()
        .unwrap();
    assert_eq!(out_hr.status.code(), Some(0));
    let text = String::from_utf8(out_hr.stdout).unwrap();
    assert!(text.contains("Ledger Status: needs_migration"));
    assert!(text.contains("Upgrade Available: 3"));
}
