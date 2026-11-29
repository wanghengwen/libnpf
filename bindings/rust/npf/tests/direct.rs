//! Two direct instances on loopback, no platform: A listens with a
//! pre-shared key, publishes app resource "echo" and echoes application data
//! and channel bytes; B connects, sends data, asks for the service, sends
//! bytes over its main channel and a stream of media frames in its slots,
//! and reads its stream statistics.

use npf::*;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

const PSK: [u8; 32] = [7; 32];
const TAG: i32 = 42;

#[derive(Debug)]
enum Ev {
    Session(SessionId, bool),
    Asked(ServiceId, Option<String>, Option<String>, String),
    Data(SessionId, Vec<u8>),
    Opened(MediaId, i32),
    Frame(MediaId, usize, FrameInfo, u8),
    Closed(MediaId),
    ChOpened(ChannelId, i32),
    ChData(ChannelId, Vec<u8>),
    ChClosed(ChannelId),
}

struct H {
    tx: Sender<Ev>,
    echo: bool,
}

impl Handler for H {
    fn log(&self, level: Level, line: &str) {
        if level >= Level::Warn {
            eprintln!("{line}");
        }
    }
    fn session(&self, _: &Instance, s: SessionId, up: bool, _info: &str) {
        let _ = self.tx.send(Ev::Session(s, up));
    }
    fn data(&self, npf: &Instance, s: SessionId, data: &[u8]) {
        if self.echo {
            npf.session_send(s, data).expect("echo from the callback");
        }
        let _ = self.tx.send(Ev::Data(s, data.to_vec()));
    }
    fn service_request(
        &self,
        npf: &Instance,
        _s: SessionId,
        svc: ServiceId,
        r: &ServiceRequest<'_>,
    ) {
        let _ = self.tx.send(Ev::Asked(
            svc,
            r.proto.map(str::to_owned),
            r.body_json.map(str::to_owned),
            r.can_json.to_owned(),
        ));
        let slots = [Slot { tag: TAG, n: 4 }, Slot { tag: TAG + 1, n: 4 }];
        npf.service_answer(svc, true, Some(r#"{"ok":true}"#), &slots)
            .expect("accepted from the callback");
    }
    fn media_open(
        &self,
        _: &Instance,
        _s: SessionId,
        _svc: ServiceId,
        m: MediaId,
        tag: i32,
    ) -> bool {
        let _ = self.tx.send(Ev::Opened(m, tag));
        tag == TAG
    }
    fn media_frame(&self, _: &Instance, m: MediaId, frame: &[u8], info: FrameInfo) {
        let _ = self.tx.send(Ev::Frame(m, frame.len(), info, frame[0]));
    }
    fn media_closed(&self, _: &Instance, m: MediaId) {
        let _ = self.tx.send(Ev::Closed(m));
    }
    fn channel_open(
        &self,
        _: &Instance,
        _s: SessionId,
        _svc: ServiceId,
        ch: ChannelId,
        tag: i32,
    ) -> bool {
        let _ = self.tx.send(Ev::ChOpened(ch, tag));
        tag == TAG
    }
    fn channel_data(&self, npf: &Instance, ch: ChannelId, data: &[u8]) {
        if self.echo {
            npf.channel_send(ch, data).expect("echo on the channel");
        }
        let _ = self.tx.send(Ev::ChData(ch, data.to_vec()));
    }
    fn channel_closed(&self, _: &Instance, ch: ChannelId) {
        let _ = self.tx.send(Ev::ChClosed(ch));
    }
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("npf-rs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn wait<T>(rx: &Receiver<Ev>, what: &str, mut f: impl FnMut(Ev) -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(ev) => {
                if let Some(v) = f(ev) {
                    return v;
                }
            }
            Err(_) => panic!("timed out waiting for {what}"),
        }
    }
}

#[test]
fn defaults() {
    assert_eq!((api_version(), API_VERSION), (2, 2));
    assert!(!version().is_empty());
    let o = MediaOpt::new(ServiceId(1), 3);
    assert_eq!(
        (o.service, o.tag, o.prio, o.max_age_ms, o.fec),
        (ServiceId(1), 3, 1, 500, Fec::Auto)
    );
    assert!(!o.drop_until_key && !o.rcv_drop_until_key);
    assert_eq!(Setup::default().punch_lead_ms, -1);
    let s = ShareOpt::new();
    assert_eq!(
        (s.uses, s.ttl_s, s.temp, s.member_ttl_s),
        (1, 86400, false, 0)
    );
}

#[test]
fn direct_data_and_media() {
    // below the ephemeral range, which other programs here take
    let port = 27800 + (std::process::id() % 100) as u16;
    let (da, db) = (tmpdir("a"), tmpdir("b"));
    let (txa, rxa) = channel();
    let (txb, rxb) = channel();

    let mut oa = Options::direct(&da, Some(("127.0.0.1", port)), PSK);
    oa.log_level = Some(Level::Warn);
    let a = Npf::new(
        &oa,
        H {
            tx: txa,
            echo: true,
        },
    )
    .expect("A");
    let mut ob = Options::direct(&db, None, PSK);
    ob.log_level = Some(Level::Warn);
    let b = Npf::new(
        &ob,
        H {
            tx: txb,
            echo: false,
        },
    )
    .expect("B");
    assert_eq!(b.node_key().unwrap().len(), 43);
    let mut echo = Resource::new(ResourceKind::App, "echo");
    echo.svc = Some("echo".into());
    echo.proto = vec!["echo/1".into()];
    echo.caps = vec!["talk".into()];
    a.resource_put(&echo).unwrap();
    // a paused resource is kept and told as it is
    let mut web = Resource::new(ResourceKind::Tcp, "web");
    web.service = Endpoint::new("127.0.0.1", 80);
    web.off = true;
    a.resource_put(&web).unwrap();
    let rl = a.resource_list(None).unwrap();
    assert_eq!(rl.len(), 2);
    assert!(rl.iter().any(|r| r.name == "web" && r.off && r.port == 80));
    assert!(rl.iter().any(|r| r.name == "echo" && !r.off && r.up));
    a.resource_remove("web").unwrap();
    // the application's own data in local.json
    assert_eq!(a.app_data_get("ui").unwrap(), None);
    a.app_data_set("ui", Some(r#"{"theme":"dark"}"#)).unwrap();
    assert_eq!(
        a.app_data_get("ui").unwrap().as_deref(),
        Some(r#"{"theme":"dark"}"#)
    );
    assert_eq!(
        a.app_data_set("ui", Some("{")).unwrap_err().kind,
        ErrorKind::Invalid
    );
    a.app_data_set("ui", None).unwrap();
    assert_eq!(a.app_data_get("ui").unwrap(), None);
    assert!(a.status_json_redacted().unwrap().starts_with('{'));
    // no device here, nobody logged in
    assert_eq!(a.pairing_list().unwrap_err().kind, ErrorKind::State);
    assert!(b.terminal_code(|_| ()).is_err());
    assert!(b.primary_list(|_| ()).is_err());
    assert!(b.request("account_get", None, false, |_| ()).is_err());
    a.start().unwrap();
    b.start().unwrap();

    let peer = b
        .peer_create(&PeerOpt::new(Target::Direct {
            host: "127.0.0.1".into(),
            port,
            psk: PSK,
        }))
        .expect("peer");
    let sb = wait(&rxb, "B's session", |e| match e {
        Ev::Session(s, true) => Some(s),
        _ => None,
    });
    let sa = wait(&rxa, "A's session", |e| match e {
        Ev::Session(s, true) => Some(s),
        _ => None,
    });
    let pi = b.peer_get(peer).unwrap();
    assert_eq!(pi.session, Some(sb));
    assert_eq!((pi.code, pi.configured), (CodeState::None, false));
    assert!(b.session_info(sb).unwrap().outgoing);
    let si = a.session_info(sa).unwrap();
    assert!(!si.outgoing);
    assert_eq!(
        (si.role, si.account, si.row),
        (SessionRole::None, None, None)
    );

    // a forward with its title
    let mut fo = ForwardOpt::new(
        ForwardKind::Local,
        Endpoint::new("127.0.0.1", 0),
        Endpoint::new("127.0.0.1", 9),
    );
    fo.title = Some("discard".into());
    let fwd = b.forward_create(peer, &fo).unwrap();
    let fi = b.forward_get(fwd).unwrap();
    assert_eq!(
        (fi.peer, fi.title.as_str(), fi.auto),
        (peer, "discard", false)
    );
    assert_eq!((fi.target_port, fi.target_host.as_str()), (9, "127.0.0.1"));
    b.forward_set_title(fwd, "").unwrap();
    assert_eq!(b.forward_get(fwd).unwrap().title, "");
    assert_eq!(b.forward_list(Some(peer)).unwrap(), vec![fwd]);
    b.forward_remove(fwd).unwrap();
    assert_eq!(b.session_list().unwrap(), vec![sb]);
    assert!(b.sessions_json().unwrap().starts_with('['));

    // application data, echoed by A from its callback
    b.session_send(sb, b"hello npf").unwrap();
    let back = wait(&rxb, "the echo", |e| match e {
        Ev::Data(s, d) if s == sb => Some(d),
        _ => None,
    });
    assert_eq!(back, b"hello npf");
    assert_eq!(
        b.session_send(sb, &vec![0u8; SESSION_SEND_MAX + 1])
            .unwrap_err()
            .kind,
        ErrorKind::TooBig
    );

    // the service: refused for a resource not there or a version not
    // spoken, then accepted with its main channel and slots
    let (txs, rxs) = channel();
    let ask = |res: &str, proto: &str| {
        let txs = txs.clone();
        b.service_open(sb, res, Some(proto), Some(r#"{"hi":1}"#), move |r| {
            let _ = txs.send(r);
        })
        .unwrap()
    };
    let answer = || {
        rxs.recv_timeout(Duration::from_secs(15))
            .expect("an answer")
    };
    ask("nope", "echo/1");
    assert_eq!(answer().unwrap_err().kind, ErrorKind::Forbidden);
    ask("echo", "echo/9");
    assert_eq!(answer().unwrap_err().kind, ErrorKind::Version);
    let svc = ask("echo", "echo/1");
    let ans = answer().expect("accepted");
    assert_eq!(ans.service, svc);
    assert_eq!(ans.body.as_deref(), Some(r#"{"ok":true}"#));
    assert_eq!(
        ans.slots,
        [Slot { tag: TAG, n: 4 }, Slot { tag: TAG + 1, n: 4 }]
    );
    let asvc = wait(&rxa, "A's request", |e| match e {
        Ev::Asked(id, p, body, can) => {
            assert_eq!(p.as_deref(), Some("echo/1"));
            assert_eq!(body.as_deref(), Some(r#"{"hi":1}"#));
            assert_eq!(can, r#"["talk"]"#);
            Some(id)
        }
        _ => None,
    });
    assert_eq!(
        b.channel_open(sb, &ChannelOpt::new(svc, TAG))
            .unwrap_err()
            .kind,
        ErrorKind::Forbidden,
        "the caller opens no channels"
    );
    assert_eq!(
        b.media_open(sb, &MediaOpt::new(svc, TAG + 2))
            .unwrap_err()
            .kind,
        ErrorKind::Forbidden,
        "nor media streams outside its slots"
    );
    assert_eq!(
        b.service_cancel(svc).unwrap_err().kind,
        ErrorKind::NotFound,
        "accepted: nothing to take back"
    );
    assert_ne!(asvc, ServiceId(0));

    // the main channel: bytes there and back (A echoes)
    let ch = ans.channel;
    let sent: Vec<u8> = (0..1u32 << 20).map(|i| (i ^ (i >> 8)) as u8).collect();
    for piece in sent.chunks(64 << 10) {
        b.channel_send(ch, piece).unwrap();
    }
    let mut back = Vec::new();
    wait(&rxb, "the channel's echo", |e| {
        if let Ev::ChData(id, d) = e {
            assert_eq!(id, ch);
            back.extend_from_slice(&d);
        }
        (back.len() >= sent.len()).then_some(())
    });
    assert!(back == sent, "the bytes came back intact, in order");
    assert_eq!(
        b.channel_send(ch, &vec![0u8; CHANNEL_BUFFER + 1])
            .unwrap_err()
            .kind,
        ErrorKind::TooBig
    );

    // a refused stream, then frames on a taken one
    let refused = b.media_open(sb, &MediaOpt::new(svc, TAG + 1)).unwrap();
    wait(&rxa, "the refused stream", |e| match e {
        Ev::Opened(_, t) if t == TAG + 1 => Some(()),
        _ => None,
    });
    let mut mo = MediaOpt::new(svc, TAG);
    mo.drop_until_key = true;
    mo.rcv_drop_until_key = true;
    let m = b.media_open(sb, &mo).unwrap();
    const FRAMES: u32 = 60;
    for f in 0..FRAMES {
        let frame = vec![f as u8; if f % 10 == 0 { 20000 } else { 3000 }];
        b.media_send(m, &frame, f % 10 == 0).unwrap();
        // as an encoder does: all at once is more than the stream sends at
        // its start, and drop_until_key then drops up to the next key frame
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut got = 0u32;
    let mut am = None;
    wait(&rxa, "the frames", |e| {
        match e {
            Ev::Opened(id, TAG) => am = Some(id),
            Ev::Frame(id, len, fi, first) => {
                assert_eq!(Some(id), am);
                assert_eq!(fi.frame_no, got, "in order, none lost on loopback");
                assert_eq!(fi.key, got % 10 == 0);
                assert_eq!(first, got as u8);
                assert_eq!(len, if fi.key { 20000 } else { 3000 });
                got += 1;
            }
            _ => {}
        }
        (got == FRAMES).then_some(())
    });
    let st = b.media_stats(m).unwrap();
    assert!(st.srtt_ms < 1000, "{st:?}");
    assert_eq!(st.frames_dropped, 0);

    // closing on B ends A's receiving stream
    b.media_close(m).unwrap();
    let _ = b.media_close(refused);
    wait(&rxa, "media_closed", |e| {
        matches!(e, Ev::Closed(id) if Some(id) == am).then_some(())
    });
    assert_eq!(
        b.media_send(m, b"x", false).unwrap_err().kind,
        ErrorKind::NotFound
    );

    // A opens a channel of the service; closing the main channel ends it too
    let ach = a.channel_open(sa, &ChannelOpt::new(asvc, TAG)).unwrap();
    let bch = wait(&rxb, "A's channel at B", |e| match e {
        Ev::ChOpened(id, TAG) => Some(id),
        _ => None,
    });
    b.channel_close(ch).unwrap();
    wait(&rxa, "channel_closed at A", |e| {
        matches!(e, Ev::ChClosed(_)).then_some(())
    });
    wait(&rxb, "A's channel closed at B", |e| {
        matches!(e, Ev::ChClosed(id) if id == bch).then_some(())
    });
    assert_eq!(
        a.channel_send(ach, b"x").unwrap_err().kind,
        ErrorKind::NotFound
    );
    assert_eq!(
        b.channel_send(ch, b"x").unwrap_err().kind,
        ErrorKind::NotFound
    );
    assert_eq!(
        b.media_open(sb, &MediaOpt::new(svc, TAG)).unwrap_err().kind,
        ErrorKind::NotFound,
        "the service is over"
    );

    b.peer_remove(peer).unwrap();
    wait(&rxa, "the end of A's session", |e| {
        matches!(e, Ev::Session(s, false) if s == sa).then_some(())
    });
    drop(b);
    drop(a);
    let _ = std::fs::remove_dir_all(da);
    let _ = std::fs::remove_dir_all(db);
}
