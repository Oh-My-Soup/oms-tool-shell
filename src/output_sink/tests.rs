use std::{fs, sync::Arc};

use super::*;

fn test_redactor() -> OutputRedactor {
    Arc::new(|text: &str| text.replace("SECRET_API_KEY_12345", "[REDACTED]"))
}

#[test]
fn middle_elision_spills_to_disk_artifact_with_sha256_digest() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let config = OutputSinkConfig::default()
        .with_inline_budget(256, 96)
        .with_spill(scratch.path(), "shell-run-alpha")
        .with_redactor(test_redactor());
    let mut sink = OutputSink::new(config);
    for idx in 1..=60 {
        sink.push_str(&format!(
            "line-{idx:03}: payload text for spill verification\n"
        ));
    }
    let summary = sink.finish();
    assert!(summary.truncated);
    assert!(summary.elided_bytes.is_some_and(|bytes| bytes > 0));
    assert!(summary.output.contains("line-001:"));
    assert!(summary.output.contains("elided from middle"));
    assert!(summary.output.contains("line-060:"));

    let artifact_id = summary.artifact_id.as_deref().expect("artifact_id");
    assert!(
        artifact_id.starts_with("shell-run-alpha-"),
        "expected unique suffixed id, got {artifact_id}"
    );
    let expected_uri = spill_artifact_uri(artifact_id);
    assert_eq!(summary.artifact_uri.as_deref(), Some(expected_uri.as_str()));
    let artifact = summary.to_tool_artifact().expect("tool artifact");
    assert_eq!(artifact.blob_ref.as_str(), expected_uri);
    let disk_bytes = fs::read(summary.artifact_path.expect("path")).expect("read spill");
    assert_eq!(ContentDigest::sha256_of(&disk_bytes), artifact.digest);
    assert!(String::from_utf8_lossy(&disk_bytes).contains("line-030:"));
}

#[test]
fn spill_fails_closed_without_redactor_and_redacts_secrets_without_overwriting_existing_files() {
    let scratch = tempfile::tempdir().expect("scratch dir");

    // 1. Without a redactor, overflowing output NEVER writes an unredacted spill file.
    let mut unredacted_sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(64, 32)
            .with_spill(scratch.path(), "job-1"),
    );
    for idx in 0..20 {
        unredacted_sink.push_str(&format!("line-{idx}: SECRET_API_KEY_12345\n"));
    }
    let unredacted_summary = unredacted_sink.finish();
    assert!(unredacted_summary.truncated);
    assert_eq!(unredacted_summary.artifact_uri, None);
    assert_eq!(unredacted_summary.artifact_path, None);
    assert_eq!(
        fs::read_dir(scratch.path()).expect("read scratch").count(),
        0,
        "no spill file may be created without an attached redactor"
    );

    // 2. With a redactor, secrets (even split across chunks) are redacted on disk AND two runs
    //    sharing the same base id ("job-1") create two distinct files without overwriting.
    let mut run_a = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(64, 32)
            .with_spill(scratch.path(), "job-1")
            .with_redactor(test_redactor()),
    );
    run_a.push_str("prefix-run-a ");
    run_a.push_str("SECRET_API_");
    run_a.push_str("KEY_12345\n");
    for idx in 0..10 {
        run_a.push_str(&format!("run-a-line-{idx}: padding-payload\n"));
    }
    let summary_a = run_a.finish();
    let path_a = summary_a.artifact_path.clone().expect("path a");
    let digest_a = summary_a.artifact_digest.clone().expect("digest a");

    let mut run_b = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(64, 32)
            .with_spill(scratch.path(), "job-1")
            .with_redactor(test_redactor()),
    );
    for idx in 0..10 {
        run_b.push_str(&format!("run-b-line-{idx}: different-payload\n"));
    }
    let summary_b = run_b.finish();
    let path_b = summary_b.artifact_path.clone().expect("path b");

    assert_ne!(path_a, path_b, "second run must not collide with first");
    let bytes_a = fs::read(&path_a).expect("read spill a");
    assert_eq!(
        ContentDigest::sha256_of(&bytes_a),
        digest_a,
        "first artifact must remain intact with original SHA-256 digest"
    );
    let text_a = String::from_utf8(bytes_a).expect("utf8");
    assert!(
        !text_a.contains("SECRET_API_KEY_12345"),
        "secret must be redacted on disk: {text_a}"
    );
    assert!(
        text_a.contains("[REDACTED]"),
        "redaction marker must appear on disk: {text_a}"
    );
}

#[test]
fn small_output_does_not_create_spill_file() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let mut sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(4096, 1024)
            .with_spill(scratch.path(), "small-run")
            .with_redactor(test_redactor()),
    );
    sink.push_str("hello world\n");
    let summary = sink.finish();
    assert!(!summary.truncated);
    assert_eq!(summary.artifact_uri, None);
    assert_eq!(
        fs::read_dir(scratch.path()).expect("read scratch").count(),
        0
    );
}

#[test]
fn artifact_cap_elides_middle_of_oversized_spill_file() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let mut sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(64, 32)
            .with_artifact_cap(256, 96)
            .with_spill(scratch.path(), "capped-run")
            .with_redactor(test_redactor()),
    );
    for idx in 1..=50 {
        sink.push_str(&format!("entry-{idx:02}-abcdefghijkl\n"));
    }
    let summary = sink.finish();
    assert!(summary.artifact_elided_bytes.is_some_and(|bytes| bytes > 0));
    let disk_text =
        fs::read_to_string(summary.artifact_path.expect("path")).expect("read capped spill");
    assert!(disk_text.contains("[ARTIFACT TRUNCATED:"));
    assert!(disk_text.contains("entry-01-"));
    assert!(disk_text.contains("entry-50-"));
}

#[test]
fn push_bytes_replaces_interior_invalid_utf8_and_defers_only_trailing_incomplete_sequence() {
    let mut sink = OutputSink::new(OutputSinkConfig::default());
    // Latin-1 byte 0xE9 in the middle + first byte of 'é' (0xC3) at end of chunk 1.
    sink.push_bytes(&[b'a', 0xE9, b'b', 0xC3]);
    // Second byte of 'é' (0xA9) at start of chunk 2.
    sink.push_bytes(&[0xA9, b'c']);
    let summary = sink.finish();
    assert_eq!(summary.output, "a\u{FFFD}b\u{00E9}c");
}

#[test]
fn validate_artifact_id_rejects_windows_reserved_device_names_and_trailing_dots() {
    assert!(validate_artifact_id("job-1").is_ok());
    assert!(validate_artifact_id("svc-1-api.v1").is_ok());
    for bad in [
        "CON",
        "con",
        "PRN",
        "AUX",
        "NUL",
        "nul.anything",
        "COM1",
        "com9.log",
        "LPT1",
        "lpt9.part",
        "bad..id",
        "trailing.",
    ] {
        assert!(
            validate_artifact_id(bad).is_err(),
            "artifact id `{bad}` must be rejected"
        );
    }
}
