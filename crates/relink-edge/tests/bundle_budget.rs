//! The Worker's size budget: `check-bundle.sh` passes a bundle within every
//! budget and fails one over any of them, and the build that CI measures is
//! the size-optimised one the budget was set for.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Bytes gzip cannot shrink, so a file's gzipped size is close to its size.
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24) as u8
        })
        .collect()
}

struct Bundle {
    dir: PathBuf,
}

impl Bundle {
    fn new(name: &str, wasm: &[u8], js: &[u8]) -> Bundle {
        let dir = std::env::temp_dir().join(format!("relink-bundle-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index_bg.wasm"), wasm).unwrap();
        fs::write(dir.join("index.js"), js).unwrap();
        Bundle { dir }
    }

    fn check(&self, wasm_gz: u64, wasm: u64, js_gz: u64) -> Output {
        run(&self.dir, wasm_gz, wasm, js_gz)
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run(dir: &Path, wasm_gz: u64, wasm: u64, js_gz: u64) -> Output {
    Command::new("bash")
        .arg(crate_dir().join("check-bundle.sh"))
        .arg(dir)
        .env("RELINK_EDGE_WASM_GZ_BUDGET", wasm_gz.to_string())
        .env("RELINK_EDGE_WASM_BUDGET", wasm.to_string())
        .env("RELINK_EDGE_JS_GZ_BUDGET", js_gz.to_string())
        .output()
        .expect("bash runs check-bundle.sh")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A 40,000-byte incompressible module (about 40,030 gzipped) and a
/// 6,000-byte script (about 6,030 gzipped).
fn sample(name: &str) -> Bundle {
    Bundle::new(
        name,
        &noise(40_000, 0x9e37_79b9),
        &noise(6_000, 0x7f4a_7c15),
    )
}

#[test]
fn a_bundle_within_every_budget_passes_and_reports_its_sizes() {
    let b = sample("within");
    let o = b.check(41_000, 40_000, 7_000);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let out = stdout(&o);
    // The raw size is exact; it sits exactly on its budget, which passes.
    assert!(out.contains("40000 of     40000 (100.0%)  ok"), "{out}");
    assert_eq!(out.matches(" ok\n").count(), 3, "{out}");
    assert!(!out.contains("OVER"), "{out}");
}

#[test]
fn each_budget_fails_the_check_on_its_own() {
    let b = sample("over");
    for (budgets, line) in [
        ((40_000, 40_000, 7_000), "wasm gzipped"),
        ((41_000, 39_999, 7_000), "wasm  "),
        ((41_000, 40_000, 6_000), "js gzipped"),
    ] {
        let o = b.check(budgets.0, budgets.1, budgets.2);
        assert_eq!(o.status.code(), Some(1), "{budgets:?}: {}", stdout(&o));
        let out = stdout(&o);
        let over: Vec<&str> = out.lines().filter(|l| l.contains("OVER")).collect();
        assert_eq!(over.len(), 1, "{budgets:?}: {out}");
        assert!(over[0].starts_with(line), "{budgets:?}: {out}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("over budget"), "{err}");
    }
    // The raw module one byte over says by how much.
    let o = b.check(41_000, 39_999, 7_000);
    assert!(
        stdout(&o).contains("OVER BUDGET by 1 bytes"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn compressible_output_is_measured_gzipped() {
    // 200,000 zero bytes gzip to a few hundred: well within a 1,000-byte
    // gzipped budget, while the raw budget still sees all of them.
    let b = Bundle::new("zeros", &[0; 200_000], b"export default {};\n");
    let o = b.check(1_000, 200_000, 100);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let o = b.check(1_000, 199_999, 100);
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
}

#[test]
fn a_missing_or_empty_build_is_an_error_not_a_pass() {
    let b = sample("missing");
    fs::remove_file(b.dir.join("index.js")).unwrap();
    let o = b.check(u32::MAX.into(), u32::MAX.into(), u32::MAX.into());
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("index.js"));

    let b = Bundle::new("empty", b"", b"export default {};\n");
    let o = b.check(u32::MAX.into(), u32::MAX.into(), u32::MAX.into());
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("index_bg.wasm"));
}

fn read(rel: &str) -> String {
    fs::read_to_string(crate_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The lines of `toml` from `[section]` up to the next section header.
fn section<'a>(toml: &'a str, header: &str) -> Vec<&'a str> {
    toml.lines()
        .skip_while(|l| l.trim() != header)
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .map(str::trim)
        .collect()
}

#[test]
fn the_worker_builds_with_the_size_profile_and_wasm_opt() {
    let workspace = read("../../Cargo.toml");
    let edge = section(&workspace, "[profile.edge]");
    assert!(edge.contains(&r#"inherits = "release""#), "{edge:?}");
    assert!(edge.contains(&r#"opt-level = "s""#), "{edge:?}");

    // worker-build reads the `custom` wasm-pack profile for --profile.
    let manifest = read("Cargo.toml");
    let opt = section(&manifest, "[package.metadata.wasm-pack.profile.custom]");
    assert!(opt.contains(&r#"wasm-opt = ["-Oz"]"#), "{opt:?}");

    let wrangler = read("wrangler.toml");
    let build = section(&wrangler, "[build]");
    assert!(
        build.contains(&r#"command = "worker-build --profile edge""#),
        "{build:?}"
    );

    // CI measures the same build, then holds it to the budget.
    let ci = read("../../.github/workflows/ci.yml");
    let built = ci
        .find("worker-build --profile edge")
        .expect("CI builds the Worker with the edge profile");
    let checked = ci
        .find("./check-bundle.sh")
        .expect("CI runs check-bundle.sh");
    assert!(built < checked, "CI checks the bundle after building it");
    assert!(!ci.contains("worker-build --release"));
}
