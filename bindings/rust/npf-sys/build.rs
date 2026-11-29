//! Finds or builds libnpf.
//!
//! - `NPF_LIB_DIR`: link the library already built there (with `NPF_INCLUDE_DIR`
//!   for npf.h, default `$NPF_LIB_DIR/../include`). Static `libnpf.a` when it is
//!   there, else the shared library; `NPF_LINK=static|dylib` chooses.
//! - Otherwise libnpf is built with CMake from `NPF_SRC_DIR` (default: this
//!   repository, three levels up) in Release, without its tests and examples.
//!   On Linux the static libnpf.a is linked (one object, only npf.h's symbols
//!   global); elsewhere the shared library.
//! - `NPF_LINK=none`: no library at all, npf.h alone (`NPF_INCLUDE_DIR`, default
//!   the source's): for what only compares declarations (tests/layout.rs).
//!
//! `NPF_CMAKE_ARGS`: extra `-DKEY=VALUE` options for that build, space separated.
//!
//! The OpenSSL variant (`-DNPF_USE_OPENSSL=ON`): libnpf.a does not contain
//! OpenSSL, so libssl and libcrypto are linked after it (the shared library
//! brings them itself). The variant is known by the library's npf.pc
//! (`Requires.private: openssl`), or said with `NPF_OPENSSL=dylib|static`
//! (`static`: libssl.a and libcrypto.a; `no`: the program links OpenSSL
//! itself); `NPF_OPENSSL_LIB_DIR`: where they are, when not on the linker's path.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    for v in [
        "NPF_LIB_DIR",
        "NPF_INCLUDE_DIR",
        "NPF_LINK",
        "NPF_SRC_DIR",
        "NPF_CMAKE_ARGS",
        "NPF_OPENSSL",
        "NPF_OPENSSL_LIB_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let link = env::var("NPF_LINK").unwrap_or_default();
    let given_include = env::var_os("NPF_INCLUDE_DIR").map(PathBuf::from);

    let include_dir = if link == "none" {
        given_include.unwrap_or_else(|| source_dir(&manifest).join("include"))
    } else {
        let (lib_dir, include_dir) = match env::var_os("NPF_LIB_DIR") {
            Some(dir) => {
                let dir = PathBuf::from(dir);
                let inc = given_include.unwrap_or_else(|| dir.join("../include"));
                (dir, inc)
            }
            None => build_from_source(&manifest, &target_os),
        };
        let link_static = match link.as_str() {
            "static" => true,
            "dylib" => false,
            _ => target_os == "linux" && lib_dir.join("libnpf.a").exists(),
        };
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        if link_static {
            println!("cargo:rustc-link-lib=static=npf");
            link_openssl(&lib_dir);
            // libnpf.a (Linux only) needs just the C library and pthreads besides
            println!("cargo:rustc-link-lib=pthread");
        } else {
            println!("cargo:rustc-link-lib=dylib=npf");
        }
        println!("cargo:lib={}", lib_dir.display());
        include_dir
    };
    println!("cargo:include={}", include_dir.display());

    // layout check table for tests/layout.rs: the C compiler's view of npf.h
    println!("cargo:rerun-if-changed=csrc/layout.c");
    println!(
        "cargo:rerun-if-changed={}",
        include_dir.join("npf.h").display()
    );
    cc::Build::new()
        .file(manifest.join("csrc/layout.c"))
        .include(&include_dir)
        .compile("npf_sys_layout");
}

/// libssl and libcrypto after a static libnpf of the OpenSSL variant.
fn link_openssl(lib_dir: &Path) {
    let kind = match env::var("NPF_OPENSSL").as_deref() {
        Ok("no") => return,
        Ok("static") => "static",
        Ok("dylib") => "dylib",
        // npf.pc beside the library (a build directory) or installed with it
        _ if [lib_dir.join("npf.pc"), lib_dir.join("pkgconfig/npf.pc")]
            .iter()
            .filter_map(|pc| std::fs::read_to_string(pc).ok())
            .any(|pc| {
                pc.lines()
                    .any(|l| l.starts_with("Requires.private:") && l.contains("openssl"))
            }) =>
        {
            "dylib"
        }
        _ => return,
    };
    if let Some(dir) = env::var_os("NPF_OPENSSL_LIB_DIR") {
        println!(
            "cargo:rustc-link-search=native={}",
            PathBuf::from(dir).display()
        );
    }
    println!("cargo:rustc-link-lib={kind}=ssl");
    println!("cargo:rustc-link-lib={kind}=crypto");
    if kind == "static" {
        println!("cargo:rustc-link-lib=dl"); // (libcrypto.a's, before glibc 2.34)
    }
}

/// The libnpf source: `NPF_SRC_DIR`, or this repository.
fn source_dir(manifest: &Path) -> PathBuf {
    let src = env::var_os("NPF_SRC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../.."));
    let src = src
        .canonicalize()
        .unwrap_or_else(|e| panic!("libnpf source {}: {e}", src.display()));
    // canonicalize gives \\?\C:\... on Windows, which CMake's globs do not take
    let src = match src.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(plain) if !plain.starts_with("UNC") => PathBuf::from(plain),
        _ => src,
    };
    if !src.join("include/npf.h").exists() {
        panic!(
            "{} is not the libnpf source (no include/npf.h); set NPF_SRC_DIR or NPF_LIB_DIR",
            src.display()
        );
    }
    src
}

fn build_from_source(manifest: &Path, target_os: &str) -> (PathBuf, PathBuf) {
    let src = source_dir(manifest);
    for d in ["CMakeLists.txt", "include", "src", "third_party", "cmake"] {
        println!("cargo:rerun-if-changed={}", src.join(d).display());
    }

    let mut cfg = cmake::Config::new(&src);
    // MSVC: the cmake crate picks the Visual Studio generator by the
    // version it knows (older ones fail on a newer Visual Studio); Ninja,
    // in every Visual Studio developer prompt, needs no such knowledge
    println!("cargo:rerun-if-env-changed=CMAKE_GENERATOR");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        && env::var_os("CMAKE_GENERATOR").is_none()
        && std::process::Command::new("ninja")
            .arg("--version")
            .output()
            .map_or(false, |o| o.status.success())
    {
        cfg.generator("Ninja");
    }
    cfg.profile("Release")
        .define("NPF_BUILD_LIB", "ON")
        .define("NPF_BUILD_TESTS", "OFF")
        .define("NPF_BUILD_EXAMPLES", "OFF");
    if let Ok(extra) = env::var("NPF_CMAKE_ARGS") {
        for a in extra.split_whitespace() {
            let a = a.strip_prefix("-D").unwrap_or(a);
            let (k, v) = a.split_once('=').unwrap_or((a, "ON"));
            cfg.define(k, v);
        }
    }
    let out = cfg.build();
    let lib = if out.join("lib64").exists() && !out.join("lib").exists() {
        out.join("lib64")
    } else {
        out.join("lib")
    };
    if target_os == "windows" {
        // npf.dll is installed in bin/; a search path inside the build makes
        // cargo put it on PATH for `cargo test` and `cargo run` (a program
        // shipped elsewhere needs npf.dll beside it)
        println!(
            "cargo:rustc-link-search=native={}",
            out.join("bin").display()
        );
    }
    (lib, out.join("include"))
}
