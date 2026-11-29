//! npf-sys's hand-written declarations against npf.h, as bindgen reads it:
//! every function (its parameters' and result's types), structure (its
//! fields, their order and types), callback type and constant (its value),
//! both ways: npf-sys declares all of npf.h and nothing npf.h lacks. Also
//! that csrc/layout.c (the layout test's table) lists every structure and
//! field, and that src/api/npf.def exports every function.
//!
//!   npf-abi-check [NPF_H [LIB_RS [LAYOUT_C [NPF_DEF]]]]    (default: this repository's)
//!
//! Exit 0: the same; 1: the differences, listed; 77: not checked (bindgen
//! could not read the header here: no libclang, or not the C headers it
//! needs; a header that is wrong C fails the library's build, not this).

use std::collections::{BTreeMap, BTreeSet};
use std::process::exit;
use syn::{Expr, Fields, ForeignItem, Item, ReturnType, Type};

/// A structure: its repr and its fields (name, type).
type Struct = (String, Vec<(String, String)>);

/// The declarations of one side, their types as text made comparable.
#[derive(Default)]
struct Decls {
    /// name -> "fn(T, ...) -> R"
    fns: BTreeMap<String, String>,
    /// in the file's order, by name
    structs: Vec<(String, Struct)>,
    /// structures nobody sees into (npf_t, npf_runtime)
    opaque: BTreeSet<String>,
    /// the callback types: name -> type
    types: BTreeMap<String, String>,
    consts: BTreeMap<String, i128>,
}

fn int(e: &Expr, exprs: &BTreeMap<String, Expr>) -> Option<i128> {
    Some(match e {
        Expr::Lit(l) => match &l.lit {
            syn::Lit::Int(i) => i.base10_parse().ok()?,
            _ => return None,
        },
        Expr::Paren(p) => int(&p.expr, exprs)?,
        Expr::Group(g) => int(&g.expr, exprs)?,
        Expr::Cast(c) => int(&c.expr, exprs)?,
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => -int(&u.expr, exprs)?,
        Expr::Path(p) => int(exprs.get(&p.path.get_ident()?.to_string())?, exprs)?,
        Expr::Binary(b) => {
            let (l, r) = (int(&b.left, exprs)?, int(&b.right, exprs)?);
            match b.op {
                syn::BinOp::Add(_) => l + r,
                syn::BinOp::Sub(_) => l - r,
                syn::BinOp::Mul(_) => l * r,
                syn::BinOp::Shl(_) => l << r,
                syn::BinOp::BitOr(_) => l | r,
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// A type as text: paths by their last name (`::std::os::raw::c_int` is
/// `c_int`), array lengths as numbers, function pointers without their
/// parameters' names, `alias` applied (bindgen's `npf` is npf.h's `npf_t`).
fn ty(t: &Type, exprs: &BTreeMap<String, Expr>, alias: &BTreeMap<String, String>) -> String {
    let sub = |t: &Type| ty(t, exprs, alias);
    match t {
        Type::Path(p) => {
            let seg = p.path.segments.last().unwrap();
            let name = seg.ident.to_string();
            let name = match name.as_str() {
                // (what bindgen makes of uint8_t behind a pointer to an array)
                "c_uchar" => "u8".into(),
                "c_schar" => "i8".into(),
                _ => alias.get(&name).cloned().unwrap_or(name),
            };
            match &seg.arguments {
                syn::PathArguments::AngleBracketed(a) => {
                    let args: Vec<String> = a
                        .args
                        .iter()
                        .map(|g| match g {
                            syn::GenericArgument::Type(t) => sub(t),
                            g => quote::quote!(#g).to_string(),
                        })
                        .collect();
                    format!("{name}<{}>", args.join(", "))
                }
                _ => name,
            }
        }
        Type::Ptr(p) => format!(
            "*{} {}",
            if p.mutability.is_some() {
                "mut"
            } else {
                "const"
            },
            sub(&p.elem)
        ),
        Type::Array(a) => match int(&a.len, exprs) {
            Some(n) => format!("[{}; {n}]", sub(&a.elem)),
            None => {
                let len = &a.len;
                format!("[{}; {}]", sub(&a.elem), quote::quote!(#len))
            }
        },
        Type::BareFn(f) => {
            let abi = f
                .abi
                .as_ref()
                .map_or(String::new(), |a| quote::quote!(#a).to_string() + " ");
            let args: Vec<String> = f.inputs.iter().map(|a| sub(&a.ty)).collect();
            format!(
                "{}{abi}fn({}){}",
                if f.unsafety.is_some() { "unsafe " } else { "" },
                args.join(", "),
                ret(&f.output, exprs, alias)
            )
        }
        Type::Paren(p) => sub(&p.elem),
        t => quote::quote!(#t).to_string(),
    }
}

fn ret(r: &ReturnType, exprs: &BTreeMap<String, Expr>, alias: &BTreeMap<String, String>) -> String {
    match r {
        ReturnType::Default => String::new(),
        ReturnType::Type(_, t) => format!(" -> {}", ty(t, exprs, alias)),
    }
}

fn decls(what: &str, text: &str) -> Decls {
    let file = syn::parse_file(text).unwrap_or_else(|e| {
        eprintln!("npf-abi-check: {what}: {e}");
        exit(1)
    });
    // first the constants (array lengths use them) and what is only another name
    let mut exprs = BTreeMap::new();
    let mut alias = BTreeMap::new();
    for item in &file.items {
        match item {
            Item::Const(c) => {
                exprs.insert(c.ident.to_string(), (*c.expr).clone());
            }
            // bindgen: `pub struct npf` with `pub type npf_t = npf;`
            Item::Type(t) => {
                if let Type::Path(p) = &*t.ty {
                    if let Some(to) = p.path.get_ident() {
                        alias.insert(to.to_string(), t.ident.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let mut d = Decls::default();
    for item in &file.items {
        match item {
            Item::Const(c) => {
                let name = c.ident.to_string();
                match int(&c.expr, &exprs) {
                    Some(v) => d.consts.insert(name, v),
                    None => {
                        eprintln!("npf-abi-check: {what}: the value of {name} is not understood");
                        exit(1)
                    }
                };
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                // (not bindgen's names for the anonymous enums' type, nor the other names above)
                if !name.starts_with("_bindgen") && !alias.values().any(|a| *a == name) {
                    d.types.insert(name, ty(&t.ty, &exprs, &alias));
                }
            }
            Item::Struct(s) => {
                let name = s.ident.to_string();
                let name = alias.get(&name).cloned().unwrap_or(name);
                let repr: Vec<String> = s
                    .attrs
                    .iter()
                    .filter(|a| a.path().is_ident("repr"))
                    .map(|a| quote::quote!(#a).to_string())
                    .collect();
                let Fields::Named(named) = &s.fields else {
                    eprintln!("npf-abi-check: {what}: {name} has no named fields");
                    exit(1)
                };
                let fields: Vec<(String, String)> = named
                    .named
                    .iter()
                    .map(|f| {
                        (
                            f.ident.as_ref().unwrap().to_string(),
                            ty(&f.ty, &exprs, &alias),
                        )
                    })
                    .collect();
                // `_unused: [u8; 0]` (bindgen) or `_private: [u8; 0]`: opaque
                if fields.len() == 1 && fields[0].0.starts_with('_') && fields[0].1 == "[u8; 0]" {
                    d.opaque.insert(name);
                } else {
                    d.structs.push((name, (repr.join(" "), fields)));
                }
            }
            Item::ForeignMod(m) => {
                let abi = &m.abi;
                let abi = quote::quote!(#abi).to_string();
                for f in &m.items {
                    let ForeignItem::Fn(f) = f else { continue };
                    let args: Vec<String> = f
                        .sig
                        .inputs
                        .iter()
                        .map(|a| match a {
                            syn::FnArg::Typed(a) => ty(&a.ty, &exprs, &alias),
                            a => quote::quote!(#a).to_string(),
                        })
                        .collect();
                    d.fns.insert(
                        f.sig.ident.to_string(),
                        format!(
                            "{abi} fn({}){}{}",
                            args.join(", "),
                            if f.sig.variadic.is_some() { " ..." } else { "" },
                            ret(&f.sig.output, &exprs, &alias)
                        ),
                    );
                }
            }
            _ => {}
        }
    }
    d
}

/// The names of one kind on both sides, and where what the sides say of
/// one differs (`diff`). Returns how many npf.h has.
fn compare<'a, V: PartialEq + 'a>(
    kind: &str,
    c: impl Iterator<Item = (&'a String, &'a V)>,
    rust: impl Iterator<Item = (&'a String, &'a V)>,
    diff: impl Fn(&V, &V) -> String,
    bad: &mut Vec<String>,
) -> usize {
    let (c, rust): (BTreeMap<_, _>, BTreeMap<_, _>) = (c.collect(), rust.collect());
    for (name, cv) in &c {
        match rust.get(name) {
            None => bad.push(format!("{kind} {name}: in npf.h, not in npf-sys")),
            Some(rv) if rv != cv => bad.push(format!("{kind} {name}:{}", diff(cv, rv))),
            _ => {}
        }
    }
    for name in rust.keys().filter(|n| !c.contains_key(*n)) {
        bad.push(format!("{kind} {name}: in npf-sys, not in npf.h"));
    }
    c.len()
}

fn sides<V: ToString>(c: &V, rust: &V) -> String {
    format!(
        "\n    npf.h   {}\n    npf-sys {}",
        c.to_string(),
        rust.to_string()
    )
}

/// The first field (or the repr) two structures differ in.
fn struct_diff(c: &Struct, rust: &Struct) -> String {
    if c.0 != rust.0 {
        return sides(&c.0, &rust.0);
    }
    let show =
        |f: Option<&(String, String)>| f.map_or("(none)".into(), |(n, t)| format!("{n}: {t}"));
    let at = (0..c.1.len().max(rust.1.len()))
        .find(|&i| c.1.get(i) != rust.1.get(i))
        .unwrap();
    format!(
        " field {at}{}",
        sides(&show(c.1.get(at)), &show(rust.1.get(at)))
    )
}

/// The words between the parentheses that follow each `key(` of a C text.
fn calls<'a>(text: &'a str, key: &str) -> Vec<(usize, Vec<&'a str>)> {
    text.match_indices(key)
        .filter(|(at, _)| !text[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        .filter_map(|(at, _)| {
            let rest = &text[at + key.len()..];
            let args = &rest[..rest.find(')')?];
            Some((at, args.split(',').map(str::trim).collect()))
        })
        .collect()
}

fn main() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
    let arg = |i: usize, dflt: &str| std::env::args().nth(i).unwrap_or(format!("{root}/{dflt}"));
    let npf_h = arg(1, "include/npf.h");
    let lib_rs = arg(2, "bindings/rust/npf-sys/src/lib.rs");
    let layout_c = arg(3, "bindings/rust/npf-sys/csrc/layout.c");
    let npf_def = arg(4, "src/api/npf.def");
    let read = |p: &str| {
        std::fs::read_to_string(p).unwrap_or_else(|e| {
            eprintln!("npf-abi-check: {p}: {e}");
            exit(1)
        })
    };

    // (a panic is how bindgen says there is no libclang)
    let header = npf_h.clone();
    let made = std::panic::catch_unwind(move || {
        bindgen::Builder::default()
            .header(header)
            .allowlist_item("(npf|NPF)_.*")
            .layout_tests(false)
            .generate()
            .map(|b| b.to_string())
    });
    let generated = match made {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => {
            println!("SKIP: bindgen could not read {npf_h}: {e}");
            exit(77)
        }
        Err(_) => {
            println!("SKIP: bindgen could not run (no libclang?)");
            exit(77)
        }
    };
    let c = decls("bindgen's output", &generated);
    let rust = decls(&lib_rs, &read(&lib_rs));

    let mut bad = Vec::new();
    let nfns = compare("function", c.fns.iter(), rust.fns.iter(), sides, &mut bad);
    let by_name = |d: &Decls| -> BTreeMap<String, Struct> { d.structs.iter().cloned().collect() };
    let (cs, rs) = (by_name(&c), by_name(&rust));
    let nstructs = compare("structure", cs.iter(), rs.iter(), struct_diff, &mut bad);
    let opaque =
        |d: &Decls| -> BTreeMap<String, ()> { d.opaque.iter().map(|n| (n.clone(), ())).collect() };
    let (co, ro) = (opaque(&c), opaque(&rust));
    let none = |_: &(), _: &()| String::new();
    compare("opaque structure", co.iter(), ro.iter(), none, &mut bad);
    let (ct, rt) = (c.types.iter(), rust.types.iter());
    let ntypes = compare("callback type", ct, rt, sides, &mut bad);
    let (cc, rc) = (c.consts.iter(), rust.consts.iter());
    let nconsts = compare("constant", cc, rc, sides, &mut bad);

    // csrc/layout.c: sizeof(S), then offsetof(S, field) of every field, in npf.h's order
    let mut want = Vec::new();
    for (name, (_, fields)) in &c.structs {
        want.push(format!("sizeof({name})"));
        for (f, _) in fields {
            // (bindgen's name of the C field `type`)
            want.push(format!(
                "offsetof({name}, {})",
                f.strip_suffix('_').unwrap_or(f)
            ));
        }
    }
    let table = read(&layout_c);
    let mut have: Vec<(usize, String)> = calls(&table, "sizeof(")
        .into_iter()
        .filter(|(_, a)| a.len() == 1 && a[0].starts_with("npf_") && a[0] != "npf_sys_layout")
        .map(|(at, a)| (at, format!("sizeof({})", a[0])))
        .chain(
            calls(&table, "offsetof(")
                .into_iter()
                .map(|(at, a)| (at, format!("offsetof({})", a.join(", ")))),
        )
        .collect();
    have.sort();
    let have: Vec<String> = have.into_iter().map(|(_, s)| s).collect();
    if have != want {
        let at = have.iter().zip(&want).take_while(|(h, w)| h == w).count();
        bad.push(format!(
            "csrc/layout.c is not npf.h's structures and fields in order: entry {at} is {}, npf.h has {}",
            have.get(at).map_or("missing", |s| s),
            want.get(at).map_or("no more", |s| s)
        ));
    }

    // src/api/npf.def: the functions, each once
    let def = read(&npf_def);
    let exported: Vec<&str> = def
        .lines()
        .map(|l| l.split(';').next().unwrap().trim())
        .filter(|l| l.starts_with("npf_"))
        .collect();
    let set: BTreeSet<&str> = exported.iter().copied().collect();
    if set.len() != exported.len() {
        bad.push("src/api/npf.def names a function twice".into());
    }
    for f in c.fns.keys().filter(|f| !set.contains(f.as_str())) {
        bad.push(format!("function {f}: in npf.h, not in src/api/npf.def"));
    }
    for f in set.iter().filter(|f| !c.fns.contains_key(**f)) {
        bad.push(format!("function {f}: in src/api/npf.def, not in npf.h"));
    }

    if !bad.is_empty() {
        println!("{}", bad.join("\n"));
        println!("FAIL {} differences between npf.h and npf-sys", bad.len());
        exit(1);
    }
    println!(
        "PASS npf-sys as npf.h: {nfns} functions, {nstructs} structures ({} fields) and {} opaque, \
         {ntypes} callback types, {nconsts} constants; layout.c lists every field, npf.def every function",
        want.len() - nstructs,
        c.opaque.len()
    );
}
