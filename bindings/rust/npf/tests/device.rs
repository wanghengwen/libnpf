//! A device's list of who may call it, by row, its share codes and the
//! grants of a resource's name: a node with a number and a state.json made
//! here, never started (no platform).

use npf::*;
use std::path::{Path, PathBuf};

const KEY: &str = r#""kgen":1,"apk":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#;

fn device(name: &str, state: &str) -> (Npf, PathBuf) {
    let d = std::env::temp_dir().join(format!("npf-rs-dev-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let root = "nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM";
    std::fs::write(
        d.join("npf.conf"),
        format!("root = {root}\nserver = wss://127.0.0.1:1/v1/ws\nserver_pub = {root}\n"),
    )
    .unwrap();
    std::fs::write(
        d.join("node.json"),
        r#"{"number":"123456789","password":"ABCD-EFGH"}"#,
    )
    .unwrap();
    std::fs::write(d.join("state.json"), state).unwrap();
    let mut o = Options::new(Role::Node);
    o.conf_dir = Some(d.clone());
    o.overrides = vec!["udp_port = 0".into()];
    o.log_level = Some(Level::Error);
    (Npf::new(&o, NoHandler).expect("a node with a number"), d)
}

fn state(d: &Path) -> String {
    std::fs::read_to_string(d.join("state.json")).unwrap()
}

#[test]
fn pairings_by_row() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (n, d) = device(
        "rows",
        &format!(
            r#"{{"password":"pw-123456","owner":"77","paired":[
            {{"id":1,"account":"500","role":"admin",{KEY}}},
            {{"id":2,"account":"501","role":"member",{KEY},"label":"Bob","until":{},"res":["ssh"]}}]}}"#,
            now + 3600
        ),
    );
    assert_eq!(n.node_info().unwrap().number, Some(123456789));
    assert_eq!(n.pairing_password().unwrap(), "pw-123456");
    let mut ssh = Resource::new(ResourceKind::Tcp, "ssh");
    ssh.service = Endpoint::new("127.0.0.1", 22);
    n.resource_put(&ssh).unwrap();
    let mut desk = Resource::new(ResourceKind::App, "desk");
    desk.svc = Some("rustdesk".into());
    desk.proto = vec!["rustdesk/1".into()];
    desk.caps = vec!["view".into(), "control".into()];
    n.resource_put(&desk).unwrap();

    let rows = n.pairing_list().unwrap();
    assert_eq!(rows.len(), 2);
    let (a, b) = (&rows[0], &rows[1]);
    assert_eq!(
        (a.row, a.account, a.admin, a.scoped),
        (RowId(1), Some(500), true, false)
    );
    assert_eq!(
        (b.row, b.account, b.admin, b.scoped),
        (RowId(2), Some(501), false, true)
    );
    assert_eq!(
        (b.label.as_str(), b.until, b.key),
        ("Bob", now + 3600, [0; 32])
    );

    // a member's scope, expiry and label, by its row
    let scope = [
        ScopeItem {
            res: "desk".into(),
            can: Some(vec!["view".into()]),
        },
        ScopeItem::all("ssh"),
    ];
    n.pairing_set_scope(b.row, &scope).unwrap();
    assert!(state(&d).contains(r#"{"res":"desk","svc":"rustdesk","can":["view"]}"#));
    let e = n
        .pairing_set_scope(
            b.row,
            &[ScopeItem {
                res: "desk".into(),
                can: Some(vec!["file".into()]),
            }],
        )
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Invalid);
    assert!(e.message.unwrap().contains("file"));
    assert_eq!(
        n.pairing_set_scope(a.row, &scope).unwrap_err().kind,
        ErrorKind::Invalid,
        "an admin has no scope"
    );
    assert_eq!(
        n.pairing_set_scope(RowId(9), &scope).unwrap_err().kind,
        ErrorKind::NotFound
    );
    n.pairing_set_until(b.row, 0).unwrap();
    n.pairing_set_label(a.row, "me").unwrap();
    n.pairing_set_label(b.row, "").unwrap();
    let rows = n.pairing_list().unwrap();
    assert_eq!((rows[0].label.as_str(), rows[1].label.as_str()), ("me", ""));
    assert_eq!(rows[1].until, 0);

    // a share code: its options are checked here, the code is the platform's
    let mut so = ShareOpt::new();
    so.resources = scope.to_vec();
    so.label = Some("Carol".into());
    assert_eq!(
        n.share_new(&so, |_| ()).unwrap_err().kind,
        ErrorKind::State,
        "offline"
    );
    so.temp = true;
    so.member_ttl_s = 86400;
    assert_eq!(
        n.share_new(&so, |_| ()).unwrap_err().kind,
        ErrorKind::Invalid
    );

    // one row removed, then all
    assert_eq!(
        n.pairing_remove(Some(RowId(9))).unwrap_err().kind,
        ErrorKind::NotFound
    );
    n.pairing_remove(Some(a.row)).unwrap();
    let rows = n.pairing_list().unwrap();
    assert_eq!(rows.iter().map(|p| p.row).collect::<Vec<_>>(), [RowId(2)]);
    n.pairing_remove(None).unwrap();
    assert!(n.pairing_list().unwrap().is_empty());
    drop(n);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn grants_of_a_name_and_share_codes() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let secret = "x".repeat(43);
    let (n, d) = device(
        "grants",
        &format!(
            r#"{{"password":"pw-123456","owner":"77","paired":[
            {{"id":2,"account":"501","role":"member",{KEY},"res":["docs","gone"]}},
            {{"id":3,"account":"502","role":"member",{KEY},"res":["docs"]}}],
            "shares":[{{"id":"K7Q2","secret":"{secret}","uses":2,"expires":{},"res":["docs"]}}]}}"#,
            now + 3600
        ),
    );
    let shares = n.share_list().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!((shares[0].locator.as_str(), shares[0].uses), ("K7Q2", 2));
    assert_eq!(shares[0].resources, ["docs"]);

    assert_eq!(
        n.resource_grants_narrow("docs", &["Read"])
            .unwrap_err()
            .kind,
        ErrorKind::Invalid
    );
    n.resource_grants_narrow("docs", &["read"]).unwrap();
    let one = r#"{"res":"docs","can":["read"]}"#;
    assert_eq!(
        state(&d).matches(one).count(),
        3,
        "two members and the code"
    );

    n.resource_grants_drop("docs").unwrap();
    assert!(!state(&d).contains("docs"));
    let rows = n.pairing_list().unwrap();
    assert_eq!(rows.len(), 2, "a member left with nothing stays, scoped");
    assert!(rows.iter().all(|p| p.scoped));
    assert!(
        n.share_list().unwrap().is_empty(),
        "a code left with nothing goes"
    );
    assert_eq!(n.share_del("K7Q2").unwrap_err().kind, ErrorKind::NotFound);

    assert!(!n.status_json_redacted().unwrap().contains("pw-123456"));
    n.owner_reset().unwrap();
    drop(n);
    let _ = std::fs::remove_dir_all(d);
}
