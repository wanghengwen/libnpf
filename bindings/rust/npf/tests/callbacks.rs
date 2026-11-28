//! What an application does in libnpf's callbacks: dropping the last owner of
//! an instance there (libnpf refuses npf_destroy on that thread: the
//! instance and what its callbacks use must live until another thread has
//! destroyed it), and panicking there. Pairs of direct instances on
//! loopback, A listening and answering the service "echo", B calling.

use npf::*;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PSK: [u8; 32] = [9; 32];

/// Where an instance's owner is kept for a callback to drop it.
type Slot = Arc<Mutex<Option<Npf>>>;
type Act = Box<dyn FnOnce(&Instance, SessionId) + Send>;

/// What a handler leaves for the test to see once it is gone.
#[derive(Default)]
struct Trace {
    /// the event "stopped" came: the run is over
    stopped: AtomicBool,
    /// the owner was dropped in a callback
    owner_gone: AtomicBool,
    /// callbacks that came after that
    after: AtomicU32,
    /// the handler was dropped,
    freed: AtomicBool,
    /// and the run was not over then: freed under a living instance
    freed_running: AtomicBool,
}

enum Ev {
    Session(SessionId, bool),
    Data(Vec<u8>),
}

struct H {
    t: Arc<Trace>,
    tx: Sender<Ev>,
    /// done once, in the data callback
    on_data: Mutex<Option<Act>>,
}

impl H {
    fn seen(&self) {
        if self.t.owner_gone.load(SeqCst) {
            self.t.after.fetch_add(1, SeqCst);
        }
    }
}

impl Drop for H {
    fn drop(&mut self) {
        self.t
            .freed_running
            .store(!self.t.stopped.load(SeqCst), SeqCst);
        self.t.freed.store(true, SeqCst);
    }
}

impl Handler for H {
    fn log(&self, _: Level, _: &str) {
        self.seen();
    }
    fn event(&self, _: &Instance, name: &str, _: &str) {
        self.seen();
        if name == "stopped" {
            self.t.stopped.store(true, SeqCst);
        }
    }
    fn session(&self, _: &Instance, s: SessionId, up: bool, _: &str) {
        self.seen();
        let _ = self.tx.send(Ev::Session(s, up));
    }
    fn data(&self, npf: &Instance, s: SessionId, data: &[u8]) {
        self.seen();
        let _ = self.tx.send(Ev::Data(data.to_vec()));
        if data == b"panic" {
            panic!("the handler's panic (expected by the test)");
        }
        let act = self.on_data.lock().unwrap().take();
        if let Some(act) = act {
            act(npf, s);
        }
    }
    fn service_request(&self, npf: &Instance, _: SessionId, svc: ServiceId, _: &ServiceRequest) {
        self.seen();
        let _ = npf.service_answer(svc, true, None, &[]);
    }
}

struct Side {
    slot: Slot,
    t: Arc<Trace>,
    rx: Receiver<Ev>,
    session: SessionId,
}

impl Side {
    /// calls f with the instance (the slot's lock held: not from a callback that takes it)
    fn with<R>(&self, f: impl FnOnce(&Npf) -> R) -> R {
        f(self.slot.lock().unwrap().as_ref().expect("the owner"))
    }
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("npf-rs-cb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait<T>(rx: &Receiver<Ev>, what: &str, mut f: impl FnMut(Ev) -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(ev) => {
                if let Some(v) = f(ev) {
                    return v;
                }
            }
            Err(_) => panic!("timed out waiting for {what}"),
        }
    }
}

/// A (listening on its own port per test) and B with a session up, each on a
/// thread of its own or both on `rt`; `on_data`: what each does, once, in
/// its data callback.
fn pair(test: u16, rt: Option<&Arc<Runtime>>, on_data: [Option<Act>; 2]) -> (Side, Side) {
    // below the ephemeral range, which other programs here take
    let port = 27900 + (std::process::id() % 20) as u16 * 5 + test;
    let mut sides = Vec::new();
    for (i, act) in on_data.into_iter().enumerate() {
        let name = format!("{test}{}", ["a", "b"][i]);
        let listen = (i == 0).then_some(("127.0.0.1", port));
        let mut o = Options::direct(tmpdir(&name), listen, PSK);
        o.log_level = Some(Level::Warn);
        o.runtime = rt.cloned();
        let (tx, rx) = channel();
        let t = Arc::new(Trace::default());
        let h = H {
            t: t.clone(),
            tx,
            on_data: Mutex::new(act),
        };
        let npf = Npf::new(&o, h).expect("an instance");
        if i == 0 {
            let mut r = Resource::new(ResourceKind::App, "echo");
            r.svc = Some("echo".into());
            npf.resource_put(&r).unwrap();
        }
        npf.start().unwrap();
        sides.push(Side {
            slot: Arc::new(Mutex::new(Some(npf))),
            t,
            rx,
            session: SessionId(0),
        });
    }
    let (mut b, mut a) = (sides.pop().unwrap(), sides.pop().unwrap());
    b.with(|n| {
        n.peer_create(&PeerOpt::new(Target::Direct {
            host: "127.0.0.1".into(),
            port,
            psk: PSK,
        }))
        .expect("a peer")
    });
    for s in [&mut a, &mut b] {
        s.session = wait(&s.rx, "the session", |e| match e {
            Ev::Session(id, true) => Some(id),
            _ => None,
        });
    }
    (a, b)
}

/// The instance is gone and its handler with it, in that order: the handler
/// was freed after the run's end, having heard what came after its owner was
/// dropped (at least the end of the run).
fn destroyed_in_order(t: &Trace, who: &str) {
    until(&format!("{who}'s handler to be dropped"), || {
        t.freed.load(SeqCst)
    });
    assert!(
        t.stopped.load(SeqCst) && !t.freed_running.load(SeqCst),
        "{who}'s handler was freed while its instance ran"
    );
    assert!(
        t.after.load(SeqCst) >= 1,
        "{who}'s callbacks came after its owner was dropped"
    );
}

/// The answer of a service request comes from the loop, to a boxed closure:
/// the closure drops the last owner of its instance.
#[test]
fn owner_dropped_in_a_service_callback() {
    let (a, b) = pair(0, None, [None, None]);
    let (tx, rx) = channel();
    let (slot, t) = (b.slot.clone(), b.t.clone());
    b.with(|n| {
        n.service_open(b.session, "echo", None, None, move |r| {
            let owner = slot.lock().unwrap().take();
            t.owner_gone.store(true, SeqCst);
            drop(owner); // on B's thread: npf_destroy is refused here
            let _ = tx.send(r.is_ok());
        })
        .expect("asked")
    });
    assert!(rx
        .recv_timeout(Duration::from_secs(15))
        .expect("B's answer"));
    assert!(b.slot.lock().unwrap().is_none());
    assert!(
        !b.t.freed.load(SeqCst) || b.t.stopped.load(SeqCst),
        "B's handler was freed in the callback, its instance running"
    );
    // more for B's callbacks, while it lasts
    for _ in 0..20 {
        let _ = a.with(|n| n.session_send(a.session, b"more"));
        std::thread::sleep(Duration::from_millis(10));
    }
    destroyed_in_order(&b.t, "B");
    wait(&a.rx, "the end of A's session", |e| {
        matches!(e, Ev::Session(_, false)).then_some(())
    });
}

/// A command's callback (an unknown command's: code 2), here inside the
/// handler's data callback: both on the instance's thread. The handler goes
/// on using its instance after the drop.
#[test]
fn owner_dropped_in_a_command_callback() {
    let slot: Slot = Arc::new(Mutex::new(None));
    let (tx, rx) = channel();
    let (theirs, t) = (slot.clone(), Arc::new(Mutex::new(None::<Arc<Trace>>)));
    let t2 = t.clone();
    let act: Act = Box::new(move |npf, s| {
        let t = t2.lock().unwrap().clone().unwrap();
        npf.command(&["no-such-command"], move |_, _| {
            let owner = theirs.lock().unwrap().take();
            t.owner_gone.store(true, SeqCst);
            drop(owner);
        })
        .expect("the command ran");
        // the instance is still there for its callback: a call works, or is
        // refused once the other thread has begun to destroy it
        std::thread::sleep(Duration::from_millis(100));
        let r = npf.session_send(s, b"after the drop");
        let _ = tx.send(matches!(
            r.map_err(|e| e.kind),
            Ok(()) | Err(ErrorKind::State)
        ));
    });
    let (a, b) = pair(1, None, [None, Some(act)]);
    *t.lock().unwrap() = Some(b.t.clone());
    // B's owner into the slot its callback takes it from
    *slot.lock().unwrap() = b.slot.lock().unwrap().take();
    a.with(|n| n.session_send(a.session, b"drop").unwrap());
    assert!(
        rx.recv_timeout(Duration::from_secs(15))
            .expect("B's callback"),
        "a call after the drop: done or NPF_ESTATE"
    );
    destroyed_in_order(&b.t, "B");
}

/// On a shared runtime npf_destroy is refused for every instance, the
/// callback's own or not: A's callback drops B, then A. The runtime goes
/// after its last instance.
#[test]
fn owners_dropped_on_a_shared_runtime() {
    let rt = Runtime::new(1).expect("a runtime");
    let weak = Arc::downgrade(&rt);
    let slots: Arc<Mutex<Vec<Slot>>> = Arc::new(Mutex::new(Vec::new()));
    let traces: Arc<Mutex<Vec<Arc<Trace>>>> = Arc::new(Mutex::new(Vec::new()));
    let (s2, t2) = (slots.clone(), traces.clone());
    let act: Act = Box::new(move |_, _| {
        for t in t2.lock().unwrap().iter() {
            t.owner_gone.store(true, SeqCst);
        }
        for slot in s2.lock().unwrap().drain(..) {
            drop(slot.lock().unwrap().take());
        }
    });
    let (a, b) = pair(2, Some(&rt), [Some(act), None]);
    drop(rt);
    *traces.lock().unwrap() = vec![b.t.clone(), a.t.clone()];
    *slots.lock().unwrap() = vec![b.slot.clone(), a.slot.clone()];
    b.with(|n| n.session_send(b.session, b"drop").unwrap());
    destroyed_in_order(&b.t, "B");
    destroyed_in_order(&a.t, "A");
    until("the runtime to be freed", || weak.upgrade().is_none());
}

/// A panic in a handler method or in a boxed closure stops at libnpf's
/// callback: the instance goes on.
#[test]
fn panics_stop_at_the_callback() {
    let (a, b) = pair(3, None, [None, None]);
    b.with(|n| n.session_send(b.session, b"panic").unwrap());
    wait(&a.rx, "the data that panics", |e| {
        matches!(e, Ev::Data(d) if d == b"panic").then_some(())
    });
    let (tx, rx) = channel();
    b.with(|n| {
        let tx2 = tx.clone();
        n.command(&["no-such-command"], move |_, _| {
            let _ = tx2.send(());
            panic!("a command callback's panic (expected by the test)");
        })
        .unwrap();
        n.service_open(b.session, "echo", None, None, move |_| {
            let _ = tx.send(());
            panic!("a service callback's panic (expected by the test)");
        })
        .unwrap()
    });
    for what in ["the command's callback", "the service's callback"] {
        rx.recv_timeout(Duration::from_secs(15)).expect(what);
    }
    // both still work
    b.with(|n| n.session_send(b.session, b"still here").unwrap());
    wait(&a.rx, "data after the panics", |e| {
        matches!(e, Ev::Data(d) if d == b"still here").then_some(())
    });
    a.with(|n| n.session_send(a.session, b"and here").unwrap());
    wait(&b.rx, "data after the panics", |e| {
        matches!(e, Ev::Data(d) if d == b"and here").then_some(())
    });
    drop(b.slot.lock().unwrap().take());
    drop(a.slot.lock().unwrap().take());
    assert!(a.t.freed.load(SeqCst) && !a.t.freed_running.load(SeqCst));
    assert!(b.t.freed.load(SeqCst) && !b.t.freed_running.load(SeqCst));
}

/// The process exits while an instance dropped in its callback still waits
/// to be destroyed (the callback has not returned): no crash. Run again as
/// a child process, which is the one that exits.
#[test]
fn exit_with_an_instance_waiting_to_be_destroyed() {
    const CHILD: &str = "NPF_RS_EXIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "exit_with_an_instance_waiting_to_be_destroyed",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("the test again, as a child");
        assert_eq!(
            out.status.code(),
            Some(7),
            "the child's exit: {:?}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let slot: Slot = Arc::new(Mutex::new(None));
    let (tx, rx) = channel();
    let theirs = slot.clone();
    let act: Act = Box::new(move |_, _| {
        drop(theirs.lock().unwrap().take());
        let _ = tx.send(());
        std::thread::sleep(Duration::from_secs(30)); // (the process exits first)
    });
    let (a, b) = pair(4, None, [None, Some(act)]);
    *slot.lock().unwrap() = b.slot.lock().unwrap().take();
    a.with(|n| n.session_send(a.session, b"drop").unwrap());
    rx.recv_timeout(Duration::from_secs(15))
        .expect("B's callback");
    // the other thread is in npf_destroy by now, waiting for B's callback
    std::thread::sleep(Duration::from_millis(300));
    assert!(!b.t.freed.load(SeqCst), "B's callback has not returned");
    std::process::exit(7);
}
