use arcmax::archive::{FreeArcOptions, FreeArcWriter};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn arcmax_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arcmax"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arcmax_cli_test_{name}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_roundtrips_arcmax_archive() {
    let root = temp_dir("arcmax_fmt");
    let src = root.join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("a.txt"), b"hello arcmax cli").unwrap();
    fs::write(src.join("nested/b.txt"), b"nested payload ".repeat(100)).unwrap();

    let arc_path = root.join("test.arc");
    let out_dir = root.join("out");

    let status = Command::new(arcmax_bin())
        .args(["create", arc_path.to_str().unwrap(), src.to_str().unwrap(), "--method", "zstd", "--level", "3"])
        .status()
        .unwrap();
    assert!(status.success());

    let list_out = Command::new(arcmax_bin())
        .args(["list", arc_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("ArcMax (.arc)"), "stdout was: {stdout}");
    assert!(stdout.contains("src/nested/b.txt"), "stdout was: {stdout}");

    let status = Command::new(arcmax_bin())
        .args(["verify", arc_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(arcmax_bin())
        .args(["extract", arc_path.to_str().unwrap(), "-o", out_dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(out_dir.join("src/a.txt")).unwrap(), b"hello arcmax cli");
    assert_eq!(
        fs::read(out_dir.join("src/nested/b.txt")).unwrap(),
        b"nested payload ".repeat(100)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_lists_verifies_and_extracts_freearc_archive() {
    let root = temp_dir("freearc_fmt");
    let arc_path = root.join("sample.arc");
    let out_dir = root.join("out");

    let file_a = b"FreeArc LZMA content line\n".repeat(120);
    let file_b = b"Another file inside sub/dir!".to_vec();

    {
        let f = fs::File::create(&arc_path).unwrap();
        let mut w = FreeArcWriter::new(
            f,
            FreeArcOptions {
                compression: "lzma".to_string(),
                compression_level: 3,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("top.txt", &file_a).unwrap();
        w.add_file("sub/dir/leaf.txt", &file_b).unwrap();
        w.finish().unwrap();
    }

    let list_out = Command::new(arcmax_bin())
        .args(["list", arc_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("FreeArc (.arc)"), "stdout was: {stdout}");
    assert!(stdout.contains("sub/dir/leaf.txt"), "stdout was: {stdout}");

    let status = Command::new(arcmax_bin())
        .args(["verify", arc_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(arcmax_bin())
        .args(["x", arc_path.to_str().unwrap(), out_dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(out_dir.join("top.txt")).unwrap(), file_a);
    assert_eq!(fs::read(out_dir.join("sub/dir/leaf.txt")).unwrap(), file_b);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_lists_verifies_and_extracts_sea_arc_archive() {
    let root = temp_dir("sea_arc_fmt");
    let arc_path = root.join("classic.arc");
    let out_dir = root.join("out");

    let payload = b"Classic SEA ARC payload 1234567890!";
    let crc = arcmax::archive::crc16_arc(payload);

    let mut raw = Vec::new();
    raw.push(0x1A);
    raw.push(2);
    let mut name = [0u8; 13];
    name[..9].copy_from_slice(b"HELLO.TXT");
    raw.extend_from_slice(&name);
    raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&crc.to_le_bytes());
    raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw.extend_from_slice(payload);
    raw.push(0x1A);
    raw.push(0);

    fs::write(&arc_path, &raw).unwrap();

    let list_out = Command::new(arcmax_bin())
        .args(["list", arc_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("SEA ARC (.arc)"), "stdout was: {stdout}");
    assert!(stdout.contains("HELLO.TXT"), "stdout was: {stdout}");

    let status = Command::new(arcmax_bin())
        .args(["verify", arc_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(arcmax_bin())
        .args(["extract", arc_path.to_str().unwrap(), out_dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(out_dir.join("HELLO.TXT")).unwrap(), payload);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_creates_and_roundtrips_freearc_format() {
    let root = temp_dir("cli_create_freearc");
    let src = root.join("bundle");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("a.txt"), b"FreeArc created from CLI! ".repeat(64)).unwrap();
    fs::write(src.join("nested/b.txt"), b"Nested FreeArc file payload").unwrap();

    let arc_path = root.join("created.arc");
    let out_dir = root.join("out");

    let status = Command::new(arcmax_bin())
        .args([
            "create",
            arc_path.to_str().unwrap(),
            src.to_str().unwrap(),
            "--format",
            "freearc",
            "--method",
            "lzma",
            "--level",
            "3",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let list_out = Command::new(arcmax_bin())
        .args(["list", arc_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("FreeArc (.arc)"), "stdout was: {stdout}");
    assert!(stdout.contains("bundle/nested/b.txt"), "stdout was: {stdout}");

    let status = Command::new(arcmax_bin())
        .args(["verify", arc_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(arcmax_bin())
        .args(["extract", arc_path.to_str().unwrap(), "-o", out_dir.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        fs::read(out_dir.join("bundle/a.txt")).unwrap(),
        b"FreeArc created from CLI! ".repeat(64)
    );
    assert_eq!(
        fs::read(out_dir.join("bundle/nested/b.txt")).unwrap(),
        b"Nested FreeArc file payload"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_reports_a_failed_freearc_stage_and_exits() {
    let root = temp_dir("failed_stage");
    let src = root.join("a.txt");
    fs::write(&src, b"payload").unwrap();
    let mut child = Command::new(arcmax_bin())
        .args(["create", root.join("a.arc").to_str().unwrap(), src.to_str().unwrap()])
        .args(["--format", "freearc", "--method", "tor:77"])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("create hung after a failed stage");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(!status.success());
    let _ = fs::remove_dir_all(&root);
}
