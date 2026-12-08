use std::{io::Write, os::unix::fs::PermissionsExt};

use super::*;

#[test]
fn rotating_file_rotates_on_size_and_caps_backup_count() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("log");
    std::fs::create_dir_all(&dir).unwrap();

    let mut log = RotatingFile::open(&dir, "access.log", 40, 3, None).unwrap();
    for index in 0..8 {
        let line = format!("record-{index:02}-0123456789abcdef\n");
        assert!(line.len() > 20 && line.len() < 40);
        log.write_record(line.as_bytes()).unwrap();
    }
    drop(log);

    let active = std::fs::read_to_string(dir.join("access.log")).unwrap();
    let backup1 = std::fs::read_to_string(dir.join("access.log.1")).unwrap();
    let backup2 = std::fs::read_to_string(dir.join("access.log.2")).unwrap();
    let backup3 = std::fs::read_to_string(dir.join("access.log.3")).unwrap();
    assert!(!dir.join("access.log.4").exists());

    assert_eq!(active, "record-07-0123456789abcdef\n");
    assert_eq!(backup1, "record-06-0123456789abcdef\n");
    assert_eq!(backup2, "record-05-0123456789abcdef\n");
    assert_eq!(backup3, "record-04-0123456789abcdef\n");

    for name in ["access.log", "access.log.1", "access.log.2", "access.log.3"] {
        assert_eq!(
            std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn rotating_file_keeps_single_oversized_record_intact_and_rotates_on_next() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("log");
    std::fs::create_dir_all(&dir).unwrap();

    let mut log = RotatingFile::open(&dir, "error.log", 20, 2, None).unwrap();
    let large = "this-single-record-is-longer-than-twenty-bytes\n";
    log.write_all(large.as_bytes()).unwrap();
    assert!(!dir.join("error.log.1").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("error.log")).unwrap(),
        large
    );

    log.write_all(b"next\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("error.log.1")).unwrap(),
        large
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("error.log")).unwrap(),
        "next\n"
    );
}

#[test]
fn rotating_file_respects_external_truncation_without_spurious_rotation() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("log");
    std::fs::create_dir_all(&dir).unwrap();

    let mut log = RotatingFile::open(&dir, "error.log", 32, 2, None).unwrap();
    log.write_all(b"12345678901234567890\n").unwrap();
    assert!(!dir.join("error.log.1").exists());

    // Simulate external `truncate -s 0` while the writer holds the open fd.
    std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("error.log"))
        .unwrap()
        .set_len(0)
        .unwrap();

    log.write_all(b"after-truncate\n").unwrap();
    assert!(!dir.join("error.log.1").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("error.log")).unwrap(),
        "after-truncate\n"
    );
}

#[test]
fn rotating_file_with_zero_backups_replaces_active_file_cleanly() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("log");
    std::fs::create_dir_all(&dir).unwrap();

    let mut log = RotatingFile::open(&dir, "error.log", 16, 0, None).unwrap();
    log.write_all(b"first-line-123\n").unwrap();
    log.write_all(b"second-line\n").unwrap();
    assert!(!dir.join("error.log.1").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("error.log")).unwrap(),
        "second-line\n"
    );
}

#[test]
fn rotating_file_rejects_symlinks_hardlinks_and_directories() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = root.path().join("outside.log");
    std::fs::write(&outside, b"outside").unwrap();

    let real_dir = root.path().join("log");
    std::fs::create_dir_all(&real_dir).unwrap();
    symlink(&outside, real_dir.join("sym.log")).unwrap();
    assert!(RotatingFile::open(&real_dir, "sym.log", 1024, 2, None).is_err());

    std::fs::hard_link(&outside, real_dir.join("hard.log")).unwrap();
    assert!(RotatingFile::open(&real_dir, "hard.log", 1024, 2, None).is_err());

    let dir_target = real_dir.join("dir.log");
    std::fs::create_dir_all(&dir_target).unwrap();
    let error = RotatingFile::open(&real_dir, "dir.log", 1024, 2, None)
        .err()
        .unwrap();
    assert!(error.to_string().contains(dir_target.to_str().unwrap()));

    let sym_dir = root.path().join("sym-dir");
    symlink(&real_dir, &sym_dir).unwrap();
    assert!(RotatingFile::open(&sym_dir, "ok.log", 1024, 2, None).is_err());
}

#[test]
fn error_subscriber_rotates_and_formats_nginx_style() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::for_user_home_dir(root.path());
    let subscriber = error_subscriber_with_limits(&home, 220, 2).unwrap();
    tracing::subscriber::with_default(subscriber, || {
        for index in 0..6 {
            tracing::error!(
                server = "sky.lee.dhttp.net",
                peer = "zero.ai.dhttp.net",
                index,
                detail = "line1\nline2",
                "simulated error entry"
            );
        }
    });

    let dir = home.join("log");
    assert!(dir.join("error.log").is_file());
    assert!(dir.join("error.log.1").is_file());
    assert!(dir.join("error.log.2").is_file());
    assert!(!dir.join("error.log.3").exists());

    let contents = std::fs::read_to_string(dir.join("error.log")).unwrap();
    assert!(!contents.is_empty());
    let pid_prefix = format!(" [error] {}#", std::process::id());
    for line in contents.lines() {
        assert!(line.contains(&pid_prefix), "unexpected line: {line}");
        assert!(line.contains("pishoo::log::tests: simulated error entry"));
        assert!(line.contains("server: sky.lee.dhttp.net"));
        assert!(line.contains("peer: zero.ai.dhttp.net"));
        assert!(line.contains("detail: line1\\x0Aline2"));
        assert!(!line.contains('\u{1b}'));
        // Verify YYYY/MM/DD HH:MM:SS.mmm prefix shape.
        assert_eq!(&line[4..5], "/");
        assert_eq!(&line[7..8], "/");
        assert_eq!(&line[10..11], " ");
        assert_eq!(&line[13..14], ":");
        assert_eq!(&line[16..17], ":");
        assert_eq!(&line[19..20], ".");
    }
}

#[test]
fn access_log_format_matches_nginx_with_source_identity_and_sanitization() {
    let authenticated = format_access_line(&AccessEntry {
        peer: Some("zero.ai.dhttp.net"),
        method: &http::Method::GET,
        path: "/std/profile",
        version: http::Version::HTTP_3,
        status: http::StatusCode::OK,
        bytes: Some(1248),
        referer: Some("https://sky.lee.dhttp.net/app/workspace/?token=secret#frag"),
        user_agent: Some("Mozilla/5.0 \"quoted\"\nline"),
        elapsed: Duration::from_millis(4),
    });
    assert!(authenticated.starts_with("zero.ai.dhttp.net - ["));
    assert!(authenticated.contains("] \"GET /std/profile HTTP/3.0\" 200 1248 "));
    assert!(authenticated.contains("\"https://sky.lee.dhttp.net/app/workspace/\""));
    assert!(!authenticated.contains("token=secret"));
    assert!(!authenticated.contains("#frag"));
    assert!(authenticated.contains("\"Mozilla/5.0 \\x22quoted\\x22\\x0Aline\" 0.004\n"));
    assert_eq!(authenticated.lines().count(), 1);

    let anonymous_stream = format_access_line(&AccessEntry {
        peer: None,
        method: &http::Method::POST,
        path: "/bad\"path\r\n",
        version: http::Version::HTTP_2,
        status: http::StatusCode::ACCEPTED,
        bytes: None,
        referer: Some("?only=query"),
        user_agent: None,
        elapsed: Duration::from_millis(1250),
    });
    assert!(anonymous_stream.starts_with("- - ["));
    assert!(
        anonymous_stream
            .contains("] \"POST /bad\\x22path\\x0D\\x0A HTTP/2.0\" 202 - \"-\" \"-\" 1.250\n")
    );
    assert_eq!(anonymous_stream.lines().count(), 1);
}
