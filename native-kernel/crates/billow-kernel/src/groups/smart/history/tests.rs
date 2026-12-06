use super::*;
use crate::config::load_config;
use crate::groups::smart::{DialCandidate, DialPlan, OptionRoute, RoutePreview, SmartObservation, SmartState};
use crate::groups::{Member, MemberRef, MemberSource, Selected};
use crate::rules::Target;

const PRIVATE_SITE: &str = "login.private-example.test";
const PROFILE: &str = "private-profile-name";
const GROUP: &str = "my-private-smart-group";

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("billow-smart-history-{}", uuid::Uuid::new_v4()));
        create_private_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path, profile: &str) -> SmartState {
    let mut state = SmartState::default();
    state.attach_history(dir, profile, [1; 32]).unwrap();
    state
}

fn plan(s: &mut SmartState, site: &str, first: &str, b_port: u16) -> DialPlan {
    let cfg=load_config(&format!("proxies:\n  - {{name: A, type: socks5, server: private-a.node.test, port: 1001}}\n  - {{name: B, type: socks5, server: private-b.node.test, port: {b_port}, username: private-user, password: never-save-this-password}}"),"test").unwrap().config;
    let mut members = cfg.proxies.into_iter().map(|proxy| Member {
        name: proxy.name.clone(),
        source: MemberSource::Provider("private-source".into()),
        reference: MemberRef::Proxy(Arc::new(proxy)),
        provider_generation: None,
    }).collect::<Vec<_>>();
    members.sort_by_key(|member| member.name != first);
    let opts = members.iter().map(|member| {
        let MemberRef::Proxy(proxy) = &member.reference else { unreachable!() };
        OptionRoute {
            member,
            preview: RoutePreview::Leaf(Selected::Proxy { proxy: proxy.clone(), path: Vec::new() }),
            probe_alive: true,
            probe_delay: 30,
        }
    }).collect();
    s.choose(
        GROUP,
        &Target::new(site, None),
        false,
        opts,
        true,
        true,
        Instant::now(),
    )
}

fn learn(s: &mut SmartState, p: &DialPlan) {
    for _ in 0..2 {
        s.observe(
            &p.primary.smart[0],
            SmartObservation::DialReady(Duration::from_millis(14)),
            Instant::now(),
        );
        s.observe(
            &p.primary.smart[0],
            SmartObservation::FirstResponse(Duration::from_millis(25)),
            Instant::now(),
        );
    }
}

fn folder(dir: &Path) -> PathBuf {
    dir.join(".billow-smart")
        .join(hex::encode(Sha256::digest(PROFILE)))
}

#[test]
fn smart_history_restart_matches_site_source_and_endpoint_without_plaintext() {
    let d = Sandbox::new();
    let mut state = open(&d.0, PROFILE);
    let b = plan(&mut state, PRIVATE_SITE, "B", 1002);
    learn(&mut state, &b);
    let ip = plan(&mut state, "198.51.100.19", "B", 1002);
    learn(&mut state, &ip);
    drop(state);
    let disk = fs::read_to_string(folder(&d.0).join("history.json")).unwrap();
    for secret in [
        PRIVATE_SITE,
        "198.51.100.19",
        PROFILE,
        GROUP,
        "private-source",
        "private-b.node.test",
        "never-save-this-password",
        "private-user",
    ] {
        assert!(!disk.contains(secret), "{secret}");
    }
    let mut recovered = open(&d.0, PROFILE);
    let again = plan(&mut recovered, PRIVATE_SITE, "A", 1002);
    assert_eq!(again.primary.leaf, "B");
    assert_eq!(
        again.primary.smart[0].dial_baseline,
        Some(Duration::from_millis(14))
    );
    assert_eq!(
        again.primary.smart[0].response_baseline,
        Some(Duration::from_millis(25))
    );
    let sibling = plan(&mut recovered, "cdn.private-example.test", "A", 1002);
    assert_eq!(sibling.primary.leaf, "B");
    assert!(sibling.primary.smart[0].response_baseline.is_none());
    assert_eq!(
        plan(&mut recovered, "198.51.100.19", "A", 1002)
            .primary
            .leaf,
        "B"
    );
    let mut replaced = open(&d.0, PROFILE);
    assert_eq!(
        plan(&mut replaced, PRIVATE_SITE, "A", 2009).primary.leaf,
        "A"
    );
    let mut other = open(&d.0, "another-profile");
    assert_eq!(plan(&mut other, PRIVATE_SITE, "A", 1002).primary.leaf, "A");
}

#[test]
fn smart_history_clear_fences_other_process_tokens_and_queued_writes() {
    const CHILD: &str = "BILLOW_TEST_SMART_HISTORY_CLEAR_CHILD";
    if let Some(root) = std::env::var_os(CHILD) {
        let mut remote = open(Path::new(&root), PROFILE);
        assert_eq!(plan(&mut remote, PRIVATE_SITE, "A", 1002).primary.leaf, "B");
        remote.clear_history().unwrap();
        return;
    }
    let d = Sandbox::new();
    let mut old = open(&d.0, PROFILE);
    let b = plan(&mut old, PRIVATE_SITE, "B", 1002);
    learn(&mut old, &b);
    old.flush_history().unwrap();
    let pending = plan(&mut old, "pending.unrelated.test", "B", 1002);
    learn(&mut old, &pending);
    let result=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","groups::smart::history::tests::smart_history_clear_fences_other_process_tokens_and_queued_writes"])
        .env(CHILD,&d.0).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    assert!(!old.current_epoch(&b.primary));
    old.flush_history().unwrap();
    learn(&mut old, &b);
    let fresh = plan(&mut old, PRIVATE_SITE, "A", 1002);
    assert_eq!(fresh.primary.leaf, "A");
    assert_eq!(fresh.primary.smart[0].response_baseline, None);
    assert_eq!(
        plan(&mut old, "pending.unrelated.test", "A", 1002)
            .primary
            .leaf,
        "A"
    );
    learn(&mut old, &fresh);
    drop(old);
    let mut after = open(&d.0, PROFILE);
    assert_eq!(plan(&mut after, PRIVATE_SITE, "B", 1002).primary.leaf, "A");
}

fn affinity_row(at: u64, trials: u32) -> Row {
    Row {
        revision: 0,
        facts: vec![],
        at,
        value: Value::Affinity {
            route: "0".repeat(32),
            trials,
        },
    }
}

#[test]
fn smart_history_retry_keeps_concurrent_replacement_until_its_own_commit() {
    let d = Sandbox::new();
    let (h, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let dir = folder(&d.0);
    let lock = guard(&dir).unwrap();
    let key = "b".repeat(32);
    let now = millis();
    h.writer.put(h.epoch, key.clone(), affinity_row(now, 1));
    for _ in 0..2 {
        assert_eq!(h.flush().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(h.failed());
        assert_eq!(h.writer.batch().rows.len(), 1);
    }

    let writer = h.writer.clone();
    let commit = thread::spawn(move || writer.flush());
    let deadline = Instant::now() + Duration::from_secs(2);
    while Arc::strong_count(h.writer.batch().rows.peek(&key).unwrap()) == 1 {
        assert!(
            Instant::now() < deadline,
            "flush never captured the first revision"
        );
        thread::yield_now();
    }
    h.writer.put(h.epoch, key.clone(), affinity_row(now, 2));
    h.writer.put(h.epoch, key.clone(), affinity_row(now - 1, 3));
    h.writer.put(h.epoch.wrapping_sub(1), key.clone(), affinity_row(now, 4));
    drop(lock);
    commit.join().unwrap().unwrap();
    assert!(!h.failed());
    assert_eq!(h.writer.batch().rows.len(), 1);
    assert!(matches!(
        read_rows(&dir, h.epoch).unwrap()[&key].value,
        Value::Affinity { trials: 1, .. }
    ));
    h.flush().unwrap();
    assert!(h.writer.batch().rows.is_empty());
    assert!(matches!(
        read_rows(&dir, h.epoch).unwrap()[&key].value,
        Value::Affinity { trials: 2, .. }
    ));
}

#[test]
fn smart_history_failed_batch_retires_after_clear_or_new_owner() {
    for change_owner in [false, true] {
        let d = Sandbox::new();
        let (old, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
        let key = "b".repeat(32);
        let now = millis();
        old.writer.put(old.epoch, key.clone(), affinity_row(now, 1));
        let lock = guard(&folder(&d.0)).unwrap();
        assert!(old.flush().is_err());
        drop(lock);
        let (mut current, _) =
            History::open(&d.0, PROFILE, [if change_owner { 2 } else { 1 }; 32]).unwrap();
        if !change_owner {
            current.clear(true).unwrap();
        }
        current
            .writer
            .put(current.epoch, key.clone(), affinity_row(now - 1, 2));
        current.flush().unwrap();
        old.flush().unwrap();
        assert!(!old.failed());
        assert!(old.writer.batch().rows.is_empty());
        assert!(matches!(
            read_rows(&folder(&d.0), current.epoch).unwrap()[&key].value,
            Value::Affinity { trials: 2, .. }
        ));
    }
}

#[test]
fn smart_history_missing_owner_keeps_dirty_evidence_until_verified() {
    let d = Sandbox::new();
    let (h, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let dir = folder(&d.0);
    let marker = dir.join("members");
    let saved = fs::read(&marker).unwrap();
    let key = "b".repeat(32);
    fs::remove_file(&marker).unwrap();
    h.writer
        .put(h.epoch, key.clone(), affinity_row(millis(), 2));
    assert_eq!(h.flush().unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(h.writer.batch().rows.len(), 1);
    fs::write(&marker, saved).unwrap();
    h.flush().unwrap();
    assert!(matches!(
        read_rows(&dir, h.epoch).unwrap()[&key].value,
        Value::Affinity { trials: 2, .. }
    ));
}

#[test]
fn smart_history_older_writer_merges_only_touched_keys_and_never_rolls_back_newer_records() {
    let d = Sandbox::new();
    let (first, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let (second, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let a = "a".repeat(32);
    let b = "b".repeat(32);
    let now = millis();
    first
        .writer
        .put(first.epoch, a.clone(), affinity_row(now, 1));
    first
        .writer
        .put(first.epoch, b.clone(), affinity_row(now - 1, 3));
    second
        .writer
        .put(second.epoch, a.clone(), affinity_row(now, 2));
    second.flush().unwrap();
    first.flush().unwrap();
    let (reopened, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    assert_eq!(reopened.affinity(&a, Instant::now()).unwrap().1, 2);
    assert_eq!(reopened.affinity(&b, Instant::now()).unwrap().1, 3);
}

#[test]
fn smart_history_eviction_expiration_and_damage_are_bounded() {
    let d = Sandbox::new();
    let (h, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let epoch = h.epoch;
    let now = millis();
    for n in 0..MAX_ROWS * 3 {
        h.writer.put(
            epoch,
            format!("{n:032x}"),
            Row {
                revision: 0,
                facts: vec![],
                at: now,
                value: Value::Affinity {
                    route: "a".repeat(32),
                    trials: 1,
                },
            },
        );
    }
    assert_eq!(h.writer.batch().rows.len(), MAX_ROWS);
    h.flush().unwrap();
    let dir = folder(&d.0);
    let mut disk = read_rows(&dir, epoch).unwrap();
    assert_eq!(disk.len(), MAX_ROWS);
    let malformed_key = "f".repeat(32);
    let mut malformed = Rows::new();
    malformed.insert(
        malformed_key,
        Row {
            revision: 0,
            facts: vec![],
            at: now,
            value: Value::Affinity {
                route: "bad".repeat(50_000),
                trials: 1,
            },
        },
    );
    save_rows(&dir, epoch, malformed).unwrap();
    assert!(read_rows(&dir, epoch).unwrap().is_empty());
    let cutoff = HISTORY_TTL.as_millis() as u64;
    for r in disk.values_mut() {
        r.at = now - cutoff - 1;
    }
    save_rows(&dir, epoch, disk).unwrap();
    let (expired, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    assert!(expired.restored.is_empty());
    fs::write(dir.join("history.json"), b"{damaged").unwrap();
    let mut reset = SmartState::default();
    assert_eq!(
        reset
            .attach_history(&d.0, PROFILE, [1; 32])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(h.changed());
    let route = plan(&mut reset, PRIVATE_SITE, "A", 1002);
    learn(&mut reset, &route);
    drop(reset);
    let mut after = open(&d.0, PROFILE);
    assert_eq!(plan(&mut after, PRIVATE_SITE, "B", 1002).primary.leaf, "A");
    assert!(fs::metadata(dir.join("history.json")).unwrap().len() < MAX_FILE as u64);
}

#[test]
fn smart_history_subscription_changed_while_stopped_or_in_another_process() {
    let d = Sandbox::new();
    let mut old = open(&d.0, PROFILE);
    let b = plan(&mut old, PRIVATE_SITE, "B", 1002);
    learn(&mut old, &b);
    old.flush_history().unwrap();
    let mut amended = SmartState::default();
    amended.attach_history(&d.0, PROFILE, [2; 32]).unwrap();
    assert_eq!(
        plan(&mut amended, PRIVATE_SITE, "A", 1002).primary.leaf,
        "A"
    );
    assert!(!old.current_epoch(&b.primary));
    // The outdated config is still alive. Even newly created samples in that
    // process cannot contaminate the current configuration's snapshot.
    let b = plan(&mut old, "unused-isolated.test", "B", 1002);
    learn(&mut old, &b);
    old.flush_history().unwrap();
    assert!(old.replace_membership([3; 32], true).is_err());
    drop(old);
    let mut current = SmartState::default();
    current.attach_history(&d.0, PROFILE, [2; 32]).unwrap();
    let x = plan(&mut current, "unused-isolated.test", "A", 1002);
    assert_eq!(x.primary.leaf, "A");
    assert!(x.primary.smart[0].response_baseline.is_none());

    learn(&mut current, &x);
    current.replace_membership([4; 32], false).unwrap();
    drop(current);
    let mut added = SmartState::default();
    added.attach_history(&d.0, PROFILE, [4; 32]).unwrap();
    assert_eq!(
        plan(&mut added, "unused-isolated.test", "B", 1002)
            .primary
            .leaf,
        "A"
    );
    added.replace_membership([2; 32], true).unwrap();
    drop(added);
    let mut back = SmartState::default();
    back.attach_history(&d.0, PROFILE, [2; 32]).unwrap();
    assert_eq!(
        plan(&mut back, "unused-isolated.test", "B", 1002)
            .primary
            .leaf,
        "B"
    );

    let b = plan(&mut back, PRIVATE_SITE, "B", 1002);
    learn(&mut back, &b);
    drop(back);
    SmartState::discard_inactive_history(&d.0, PROFILE).unwrap();
    let mut restored = SmartState::default();
    restored.attach_history(&d.0, PROFILE, [2; 32]).unwrap();
    assert_eq!(
        plan(&mut restored, PRIVATE_SITE, "A", 1002).primary.leaf,
        "A"
    );
}

#[test]
fn smart_history_profile_quota_keeps_active_cache_and_limits_files_across_network_resets() {
    let d = Sandbox::new();
    let active = open(&d.0, PROFILE);
    let root = d.0.join(".billow-smart");
    for i in 0..super::super::profile_cache::MAX_PROFILES + 4 {
        let mut h = open(&d.0, &format!("p{i}"));
        for _ in 0..3 {
            h.reset_network_history().unwrap();
        }
    }
    assert!(!active.history.as_ref().unwrap().changed());
    let dirs = fs::read_dir(&root)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().unwrap().is_dir())
        .collect::<Vec<_>>();
    assert_eq!(dirs.len(), super::super::profile_cache::MAX_PROFILES);
    for d in dirs {
        assert!(fs::read_dir(d.path()).unwrap().count() <= 7);
    }
}

#[test]
fn smart_history_clear_reports_inaccessible_profile_and_recovers_after_storage_becomes_available() {
    let d = Sandbox::new();
    let denied = d.0.join("denied");
    fs::write(&denied, b"not a directory").unwrap();
    let mut s = SmartState::default();
    assert!(s.attach_history(&denied, PROFILE, [1; 32]).is_err());
    assert!(s.storage_unavailable());
    let old = plan(&mut s, PRIVATE_SITE, "B", 1002);
    learn(&mut s, &old);
    assert!(s.clear_history().is_err());
    assert!(!s.current_epoch(&old.primary));
    fs::remove_file(&denied).unwrap();
    s.clear_history().unwrap();
    assert!(!s.storage_unavailable());
    assert_eq!(plan(&mut s, PRIVATE_SITE, "A", 1002).primary.leaf, "A");
}

#[test]
fn smart_history_group_usage_is_available_before_first_request_after_restart() {
    let d = Sandbox::new();
    let mut s = open(&d.0, PROFILE);
    let b = plan(&mut s, PRIVATE_SITE, "B", 1002);
    learn(&mut s, &b);
    drop(s);
    let mut restarted = open(&d.0, PROFILE);
    let Selected::Proxy { proxy, .. } = &b.primary.selected else {
        panic!("expected B")
    };
    let members = vec![Member {
        name: "B".into(),
        source: b.primary.source.clone(),
        reference: MemberRef::Proxy(proxy.clone()),
        provider_generation: None,
    }];
    let entry_count = restarted.history.as_ref().unwrap().restored.len();
    for _ in 0..3 {
        assert_eq!(
            restarted
                .most_used(GROUP, &members, Instant::now())
                .as_deref(),
            Some("B")
        );
    }
    assert_eq!(
        restarted.history.as_ref().unwrap().restored.len(),
        entry_count
    );
    assert!(restarted.hosts.is_empty());
    assert!(restarted.affinity.is_empty());
    assert_eq!(
        plan(&mut restarted, PRIVATE_SITE, "A", 1002).primary.leaf,
        "B"
    );
}

#[test]
fn smart_history_suspended_writer_does_not_block_new_kernel_or_report_a_false_clear() {
    let d = Sandbox::new();
    let mut reader = open(&d.0, PROFILE);
    let b = plan(&mut reader, PRIVATE_SITE, "B", 1002);
    learn(&mut reader, &b);
    reader.flush_history().unwrap();
    let held = guard(&folder(&d.0)).unwrap();
    let before = Instant::now();
    let mut starter = SmartState::default();
    assert_eq!(
        starter
            .attach_history(&d.0, PROFILE, [1; 32])
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(before.elapsed() < Duration::from_secs(2));
    assert_eq!(
        plan(&mut starter, PRIVATE_SITE, "A", 1002).primary.leaf,
        "A"
    );
    assert_eq!(
        reader.clear_history().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(held);
    reader.clear_history().unwrap();
    drop(reader);
    let mut reopened = open(&d.0, PROFILE);
    assert_eq!(
        plan(&mut reopened, PRIVATE_SITE, "A", 1002).primary.leaf,
        "A"
    );
}

fn routing_registry(
    dir: &Path,
    a_port: u16,
    b_port: u16,
    c_port: u16,
    hop_port: u16,
    members: &str,
) -> Arc<crate::groups::GroupRegistry> {
    use crate::{geodata::Geodata, groups::GroupRegistry, outbound::tls::ClientTls, provider};
    let yaml = format!(
        "proxies:
  - {{name: A, type: socks5, server: 127.0.0.1, port: {a_port}}}
  - {{name: B, type: socks5, server: 127.0.0.1, port: {b_port}, dialer-proxy: Hop}}
  - {{name: C, type: socks5, server: 127.0.0.1, port: {c_port}}}
  - {{name: H, type: socks5, server: 127.0.0.1, port: {hop_port}}}
proxy-groups:
  - {{name: S, type: smart, proxies: [{members}]}}
  - {{name: Nested, type: select, proxies: [B,A]}}
  - {{name: Hop, type: select, proxies: [H]}}
  - {{name: Other, type: smart, proxies: [C]}}
rules: ['MATCH,S']"
    );
    let config = load_config(&yaml, "test").unwrap().config;
    let tls = Arc::new(ClientTls::new(&[]));
    let providers = provider::finish(
        &config,
        provider::prepare(&config, dir, &tls).unwrap(),
        Arc::new(Geodata::default()),
        dir,
        tls.clone(),
    )
    .unwrap();
    GroupRegistry::new(
        &config,
        providers,
        tls,
        Duration::from_secs(1),
        dir.into(),
        None,
        None,
    )
    .unwrap()
}

fn actual(g: &crate::groups::GroupRegistry) -> DialCandidate {
    let action = crate::config::Action::Group(g.group_index("S").unwrap());
    g.resolve_dial_plan(action, &Target::new(PRIVATE_SITE, None), true, false)
        .unwrap()
        .primary
}

fn record(g: &crate::groups::GroupRegistry, candidate: &DialCandidate) {
    for _ in 0..2 {
        g.observe_smart(
            candidate,
            SmartObservation::FirstResponse(Duration::from_millis(10)),
        );
    }
}

#[test]
fn smart_history_nested_binding_survives_sibling_updates_and_expires_with_its_dialer() {
    let d = Sandbox::new();
    let root = routing_registry(&d.0, 2001, 2002, 2003, 2004, "Nested");
    root.attach_smart_history(&d.0, PROFILE);
    let b = actual(&root);
    assert_eq!(b.leaf, "B");
    record(&root, &b);
    assert_eq!(root.group_status("S").unwrap().now, "Nested");
    root.retire_smart();
    // Reloading from disk with A before Nested, another S candidate changed,
    // and another Smart group's endpoint changed must preserve S -> Nested -> B.
    let second = routing_registry(&d.0, 2101, 2002, 2103, 2004, "A,Nested");
    second.attach_smart_history(&d.0, PROFILE);
    assert_eq!(second.group_status("S").unwrap().now, "Nested");
    let b = actual(&second);
    assert_eq!(b.leaf, "B");
    record(&second, &b);
    let sibling = routing_registry(&d.0, 2201, 2002, 2203, 2004, "A,Nested");
    second.transfer_smart_to(&sibling);
    assert_eq!(sibling.group_status("S").unwrap().now, "Nested");
    assert_eq!(actual(&sibling).leaf, "B");
    // B keeps its source, display name and server, but the proxy chain it
    // actually uses now terminates elsewhere. Old affinity/usage must go.
    let changed = routing_registry(&d.0, 2201, 2002, 2203, 2005, "A,Nested");
    sibling.transfer_smart_to(&changed);
    assert!(changed.group_status("S").unwrap().now.is_empty());
    assert_eq!(actual(&changed).leaf, "A");
    changed.retire_smart();
    let reverted = routing_registry(&d.0, 2201, 2002, 2203, 2004, "A,Nested");
    reverted.attach_smart_history(&d.0, PROFILE);
    assert!(reverted.group_status("S").unwrap().now.is_empty());
    assert_eq!(actual(&reverted).leaf, "A");
}

#[test]
fn smart_history_busy_membership_change_quarantines_old_and_concurrent_writers_across_restart() {
    let d = Sandbox::new();
    let old = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    old.attach_smart_history(&d.0, PROFILE);
    let b = actual(&old);
    record(&old, &b);
    old.smart.lock().unwrap().flush_history().unwrap();
    let other = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    other.attach_smart_history(&d.0, PROFILE);
    let concurrent = actual(&other);
    record(&other, &concurrent);
    assert_eq!(other.group_status("S").unwrap().now, "B");
    let held = guard(&folder(&d.0)).unwrap();
    let next = routing_registry(&d.0, 2001, 2022, 2003, 2004, "B");
    old.transfer_smart_to(&next);
    assert!(next.group_status("S").unwrap().now.is_empty());
    assert!(next.smart.lock().unwrap().storage_unavailable());
    drop(held);
    assert!(other.group_status("S").unwrap().now.is_empty());
    other.smart.lock().unwrap().flush_history().unwrap();
    record(&other, &concurrent);
    let stale = actual(&other);
    record(&other, &stale);
    other.retire_smart();
    next.retire_smart();
    // Roll back the file before any process could complete the membership
    // transaction. The former marker still names this membership on disk.
    let after = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    after.attach_smart_history(&d.0, PROFILE);
    assert!(after.group_status("S").unwrap().now.is_empty());
    let fresh = actual(&after);
    assert_eq!(fresh.smart[0].response_baseline, None);
    record(&after, &fresh);
    after.retire_smart();
    let again = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    again.attach_smart_history(&d.0, PROFILE);
    assert_eq!(again.group_status("S").unwrap().now, "B");
}

#[test]
fn smart_history_changed_profile_first_started_while_busy_cannot_resurrect_an_old_snapshot() {
    let d = Sandbox::new();
    let old = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    old.attach_smart_history(&d.0, PROFILE);
    record(&old, &actual(&old));
    old.retire_smart();
    let held = guard(&folder(&d.0)).unwrap();
    let changed = routing_registry(&d.0, 2001, 2222, 2003, 2004, "B");
    changed.attach_smart_history(&d.0, PROFILE);
    assert!(changed.smart.lock().unwrap().storage_unavailable());
    assert!(changed.group_status("S").unwrap().now.is_empty());
    changed.retire_smart();
    drop(held);
    let rollback = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
    rollback.attach_smart_history(&d.0, PROFILE);
    assert!(rollback.group_status("S").unwrap().now.is_empty());
    assert_eq!(actual(&rollback).smart[0].response_baseline, None);
}

#[test]
fn smart_history_nested_evidence_evicts_by_bytes_as_well_as_count() {
    let d = Sandbox::new();
    let (h, _) = History::open(&d.0, PROFILE, [1; 32]).unwrap();
    let now = millis();
    for n in 0..MAX_ROWS {
        h.writer.put(
            h.epoch,
            format!("{n:032x}"),
            Row {
                revision: 0,
                at: now - MAX_ROWS as u64 + n as u64,
                facts: vec!["a".repeat(32); 64],
                value: Value::Affinity {
                    route: "b".repeat(32),
                    trials: 0,
                },
            },
        );
    }
    h.flush().unwrap();
    let rows = read_rows(&folder(&d.0), h.epoch).unwrap();
    assert!(rows.len() < MAX_ROWS && !rows.is_empty());
    assert!(rows.contains_key(&format!("{:032x}", MAX_ROWS - 1)));
    assert!(
        fs::metadata(folder(&d.0).join("history.json"))
            .unwrap()
            .len()
            <= MAX_FILE as u64
    );
}

#[test]
fn smart_history_directory_lock_preserves_other_members_and_fences_a_replaced_exit() {
    for hold_profile_lock in [false, true] {
        let d = Sandbox::new();
        let old = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
        old.attach_smart_history(&d.0, PROFILE);
        record(&old, &actual(&old));
        let c = old
            .resolve_dial_plan(
                crate::config::Action::Group(old.group_index("Other").unwrap()),
                &Target::new("unrelated.example", None),
                true,
                false,
            )
            .unwrap()
            .primary;
        record(&old, &c);
        old.smart.lock().unwrap().flush_history().unwrap();
        // A competing writer has an uncommitted old B observation.
        record(&old, &actual(&old));
        let global = open_private(&d.0.join(".billow-smart/profiles.lock")).unwrap();
        global.lock().unwrap();
        let same = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
        same.attach_smart_history(&d.0, PROFILE);
        assert_eq!(same.group_status("S").unwrap().now, "B");
        same.retire_smart();
        let profile_lock = hold_profile_lock.then(|| guard(&folder(&d.0)).unwrap());
        let changed = routing_registry(&d.0, 2001, 2050, 2003, 2004, "B");
        let started = Instant::now();
        changed.attach_smart_history(&d.0, PROFILE);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(changed.group_status("S").unwrap().now.is_empty());
        assert_eq!(
            changed.smart.lock().unwrap().storage_unavailable(),
            hold_profile_lock
        );
        if !hold_profile_lock {
            assert_eq!(changed.group_status("Other").unwrap().now, "C");
        }
        // No new traffic passes through the changed configuration.
        changed.retire_smart();
        drop(profile_lock);
        drop(global);
        old.retire_smart();
        let rollback = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
        rollback.attach_smart_history(&d.0, PROFILE);
        assert!(rollback.group_status("S").unwrap().now.is_empty());
        if !hold_profile_lock {
            assert_eq!(rollback.group_status("Other").unwrap().now, "C");
        }
    }
}

#[test]
fn smart_history_pending_fence_does_not_invalidate_a_newer_writer_or_replacement_directory() {
    let d = Sandbox::new();
    let mut old = open(&d.0, PROFILE);
    let plan_b = plan(&mut old, PRIVATE_SITE, "B", 1002);
    learn(&mut old, &plan_b);
    let dir = folder(&d.0);
    let pending = PendingFence::capture(&dir, [2; 32]).unwrap().unwrap();
    // Another legitimate update takes ownership while the old opener waits.
    old.replace_membership([3; 32], true).unwrap();
    let live = plan(&mut old, PRIVATE_SITE, "A", 1002);
    learn(&mut old, &live);
    old.flush_history().unwrap();
    pending.apply().unwrap();
    assert!(old.current_epoch(&live.primary));
    // A stale preflight mapping remains attached to its own file on unlink.
    #[cfg(unix)]
    {
        let retired = PendingFence::capture(&dir, [1; 32]).unwrap().unwrap();
        drop(old);
        fs::rename(&dir, d.0.join("retired-profile")).unwrap();
        let mut replacement = SmartState::default();
        replacement.attach_history(&d.0, PROFILE, [4; 32]).unwrap();
        let new = plan(&mut replacement, PRIVATE_SITE, "B", 1002);
        learn(&mut replacement, &new);
        retired.apply().unwrap();
        assert!(replacement.current_epoch(&new.primary));
    }
}

#[cfg(unix)]
#[test]
fn smart_history_partial_permissions_fence_known_changed_members_before_rollback() {
    use std::os::unix::fs::PermissionsExt;
    // A superuser can still open 0400 for writing, so it cannot exercise this
    // specific error. The independent lock tests cover its admission paths.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (denied, mode) in [
        ("profiles.lock", 0o400),
        ("key", 0o400),
        ("members", 0o400),
        ("lease-v2", 0o400),
        ("key", 0),
        ("members", 0),
    ] {
        let d = Sandbox::new();
        let old = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
        old.attach_smart_history(&d.0, PROFILE);
        record(&old, &actual(&old));
        old.retire_smart();
        let dir = folder(&d.0);
        let f = if denied == "profiles.lock" {
            // A pre-v2 cache needs the global lock exactly once for migration.
            fs::remove_file(dir.join("lease-v2")).unwrap();
            open_private(&dir.join("lease")).unwrap();
            d.0.join(".billow-smart/profiles.lock")
        } else {
            dir.join(denied)
        };
        fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
        let changed = routing_registry(&d.0, 2001, 2102, 2003, 2004, "B");
        changed.attach_smart_history(&d.0, PROFILE);
        assert!(
            changed.group_status("S").unwrap().now.is_empty(),
            "{denied}"
        );
        changed.retire_smart();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let rollback = routing_registry(&d.0, 2001, 2002, 2003, 2004, "B");
        rollback.attach_smart_history(&d.0, PROFILE);
        assert!(
            rollback.group_status("S").unwrap().now.is_empty(),
            "{denied}"
        );
    }
}

#[test]
fn smart_history_uncertain_owner_keeps_only_the_observed_generation() {
    for (name, len) in [("key", 3), ("key", 33), ("members", 3), ("members", 33)] {
        let d = Sandbox::new();
        let mut current = open(&d.0, PROFILE);
        let dir = folder(&d.0);
        assert!(PendingFence::capture(&dir, [1; 32]).unwrap().is_none());
        let path = dir.join(name);
        let original = fs::read(&path).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len)
            .unwrap();
        let uncertain = PendingFence::capture(&dir, [1; 32])
            .unwrap()
            .expect("a malformed ownership record cannot prove a match");
        fs::write(path, original).unwrap();
        current.replace_membership([2; 32], true).unwrap();
        let live = plan(&mut current, PRIVATE_SITE, "A", 1002);
        learn(&mut current, &live);
        uncertain.apply().unwrap();
        assert!(current.current_epoch(&live.primary));
    }
}

#[test]
fn smart_history_memory_only_start_retries_the_catalog_on_reload() {
    for replace_endpoint in [false, true] {
        let d = Sandbox::new();
        let registry = |port| routing_registry(&d.0, 2001, port, 2003, 2004, "B");
        let old = registry(2002);
        old.attach_smart_history(&d.0, PROFILE);
        record(&old, &actual(&old));
        old.retire_smart();
        let held = guard(&folder(&d.0)).unwrap();
        let memory = registry(2002);
        memory.attach_smart_history(&d.0, PROFILE);
        assert!(memory.smart.lock().unwrap().storage_unavailable());
        drop(held);

        let after = registry(if replace_endpoint { 2099 } else { 2002 });
        memory.transfer_smart_to(&after);
        assert!(!after.smart.lock().unwrap().storage_unavailable());
        let wanted = if replace_endpoint { "" } else { "B" };
        assert_eq!(after.group_status("S").unwrap().now, wanted);
        after.retire_smart();
        let rollback = registry(2002);
        rollback.attach_smart_history(&d.0, PROFILE);
        assert_eq!(rollback.group_status("S").unwrap().now, wanted);
    }
}

#[test]
fn smart_history_recovery_replays_the_clear_or_intermediate_catalog_before_rollback() {
    for clear in [false, true] {
        let d = Sandbox::new();
        let registry = |port| routing_registry(&d.0, 2001, port, 2003, 2004, "B");
        let old = registry(2002);
        old.attach_smart_history(&d.0, PROFILE);
        let stale = actual(&old);
        record(&old, &stale);
        let c = old
            .resolve_dial_plan(
                crate::config::Action::Group(old.group_index("Other").unwrap()),
                &Target::new("another.example", None),
                true,
                false,
            )
            .unwrap()
            .primary;
        record(&old, &c);
        old.smart.lock().unwrap().flush_history().unwrap();
        // A regular file at the root makes *all* on-disk generation markers
        // unreachable, regardless of the test user's permissions.
        let root = d.0.join(".billow-smart");
        let hidden = d.0.join("offline");
        fs::rename(&root, &hidden).unwrap();
        fs::write(&root, b"unavailable").unwrap();
        let memory = registry(2002);
        memory.attach_smart_history(&d.0, PROFILE);
        if clear {
            assert!(memory.clear_smart().is_err());
        }
        let replaced = registry(2099);
        memory.transfer_smart_to(&replaced);
        let rollback_while_offline = registry(2002);
        replaced.transfer_smart_to(&rollback_while_offline);
        assert!(rollback_while_offline
            .smart
            .lock()
            .unwrap()
            .storage_unavailable());
        fs::remove_file(&root).unwrap();
        fs::rename(hidden, &root).unwrap();

        let recovered = registry(2002);
        rollback_while_offline.transfer_smart_to(&recovered);
        assert!(!recovered.smart.lock().unwrap().storage_unavailable());
        assert!(recovered.group_status("S").unwrap().now.is_empty());
        let wanted = if clear { "" } else { "C" };
        assert_eq!(recovered.group_status("Other").unwrap().now, wanted);
        // Even old in-flight feedback must not repopulate the recovered cache.
        record(&old, &stale);
        old.retire_smart();
        recovered.retire_smart();
        let restart = registry(2002);
        restart.attach_smart_history(&d.0, PROFILE);
        assert!(restart.group_status("S").unwrap().now.is_empty());
        assert_eq!(restart.group_status("Other").unwrap().now, wanted);
    }
}

#[test]
fn smart_history_retirement_retries_pending_work_only_for_its_original_generation() {
    // A newly created cache can have the same counter and member names.
    // Its per-directory member tag must still protect the new owner.
    for (successor, replaced_directory) in [(false, false), (true, false), (true, true)] {
        for clear in [false, true] {
            let d = Sandbox::new();
            let registry = |port| routing_registry(&d.0, 2001, port, 2003, 2004, "B");
            let original = registry(2002);
            original.attach_smart_history(&d.0, PROFILE);
            record(&original, &actual(&original));
            original.retire_smart();

            let held = guard(&folder(&d.0)).unwrap();
            let memory = registry(2002);
            memory.attach_smart_history(&d.0, PROFILE);
            drop(held);
            let root = d.0.join(".billow-smart");
            let offline = d.0.join("offline");
            fs::rename(&root, &offline).unwrap();
            fs::write(&root, b"offline").unwrap();
            let pending = if clear {
                assert!(memory.clear_smart().is_err());
                memory
            } else {
                let changed = registry(2099);
                memory.transfer_smart_to(&changed);
                changed
            };
            fs::remove_file(&root).unwrap();
            fs::rename(offline, &root).unwrap();

            if replaced_directory {
                fs::rename(&root, d.0.join("evicted")).unwrap();
            }
            let next_port = if successor && !replaced_directory { 2077 } else { 2002 };
            let next = registry(next_port);
            if successor {
                next.attach_smart_history(&d.0, PROFILE);
                record(&next, &actual(&next));
                next.smart.lock().unwrap().flush_history().unwrap();
            }
            pending.retire_smart();
            pending.retire_smart();
            if successor {
                assert_eq!(next.group_status("S").unwrap().now, "B");
                next.retire_smart();
            }
            let restarted = registry(next_port);
            restarted.attach_smart_history(&d.0, PROFILE);
            assert_eq!(
                restarted.group_status("S").unwrap().now,
                if successor { "B" } else { "" }
            );
        }
    }
}
