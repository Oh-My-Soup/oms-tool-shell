use std::{fs, sync::Arc};

use super::*;

/// Test streaming literal redactor that holds back any trailing prefix matching one of its
/// patterns (mirroring `oms_security_runtime::StreamingLiteralRedactor` behavior).
#[derive(Clone)]
struct StreamingTestRedactor {
    patterns: Vec<Vec<u8>>,
    replacement: Vec<u8>,
    pending: Vec<u8>,
}

impl StreamingTestRedactor {
    fn shared(patterns: &[&[u8]]) -> Arc<dyn OutputRedactor> {
        Arc::new(Self {
            patterns: patterns.iter().map(|pat| pat.to_vec()).collect(),
            replacement: b"[REDACTED]".to_vec(),
            pending: Vec::new(),
        })
    }

    fn flush_buffer(&mut self, final_flush: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < self.pending.len() {
            let rest = &self.pending[pos..];
            if let Some(pat) = self.patterns.iter().find(|pat| rest.starts_with(pat)) {
                out.extend_from_slice(&self.replacement);
                pos = pos.saturating_add(pat.len());
                continue;
            }
            if !final_flush
                && self
                    .patterns
                    .iter()
                    .any(|pat| pat.len() > rest.len() && pat.starts_with(rest))
            {
                break;
            }
            out.push(self.pending[pos]);
            pos = pos.saturating_add(1);
        }
        self.pending.drain(..pos);
        out
    }
}

impl OutputRedactor for StreamingTestRedactor {
    fn new_stream(&self) -> Box<dyn OutputRedactor> {
        Box::new(Self {
            patterns: self.patterns.clone(),
            replacement: self.replacement.clone(),
            pending: Vec::new(),
        })
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.flush_buffer(false)
    }

    fn finish(mut self: Box<Self>) -> Vec<u8> {
        self.flush_buffer(true)
    }
}

fn sample_redactor() -> Arc<dyn OutputRedactor> {
    StreamingTestRedactor::shared(&[b"SECRET_API_KEY_12345"])
}

#[test]
fn middle_elision_spills_to_disk_artifact_with_sha256_digest() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let config = OutputSinkConfig::default()
        .with_inline_budget(256, 96)
        .with_spill(scratch.path(), "shell-run-alpha")
        .with_redactor(sample_redactor());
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
            .with_redactor(sample_redactor()),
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
            .with_redactor(sample_redactor()),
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
fn streaming_redactor_scrubs_secrets_across_64kib_lines_multiline_pem_and_head_tail_boundary() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let pem_secret = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----";
    let boundary_secret = "BOUNDARY_SECRET_TOKEN_XYZ987";
    let long_line_secret = "MINIFIED_JSON_SECRET_64K_SPLIT";
    let redactor = StreamingTestRedactor::shared(&[
        pem_secret.as_bytes(),
        boundary_secret.as_bytes(),
        long_line_secret.as_bytes(),
    ]);

    // 1. Secret straddling the 64 KiB point inside a single minified JSON line with NO newlines.
    let mut long_sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(128, 64)
            .with_spill(scratch.path(), "long-json")
            .with_redactor(Arc::clone(&redactor)),
    );
    let pad_before = "a".repeat(65_530);
    let pad_after = "z".repeat(4_096);
    long_sink.push_str(&pad_before);
    long_sink.push_str("MINIFIED_JSON_");
    long_sink.push_str("SECRET_64K_SPLIT");
    long_sink.push_str(&pad_after);
    let long_summary = long_sink.finish();
    let long_disk = fs::read_to_string(long_summary.artifact_path.expect("path")).expect("read");
    assert!(!long_disk.contains(long_line_secret));
    assert!(!long_disk.contains("MINIFIED_JSON_"));
    assert!(long_disk.contains("[REDACTED]"));

    // 2. Multiline PEM private key split across lines and chunks.
    let mut pem_sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(64, 32)
            .with_spill(scratch.path(), "pem-key")
            .with_redactor(Arc::clone(&redactor)),
    );
    pem_sink.push_str("header-line-before-key-padding-padding\n");
    pem_sink.push_str("-----BEGIN PRIVATE KEY-----\n");
    pem_sink.push_str("MIIEvQIBADANBgkq\n");
    pem_sink.push_str("-----END PRIVATE KEY-----\n");
    pem_sink.push_str("trailer-line-after-key-padding-padding\n");
    let pem_summary = pem_sink.finish();
    let pem_disk = fs::read_to_string(pem_summary.artifact_path.expect("path")).expect("read");
    assert!(!pem_disk.contains("MIIEvQIBADANBgkq"), "disk={pem_disk}");
    assert!(!pem_disk.contains("BEGIN PRIVATE KEY"), "disk={pem_disk}");
    assert!(pem_disk.contains("[REDACTED]"), "disk={pem_disk}");

    // 3. Secret straddling the exact `artifact_head_bytes` boundary (head=64, max=256):
    //    because redaction runs BEFORE head/tail splitting, neither the head nor the tail may
    //    contain any raw prefix/suffix of the secret.
    for prefix_len in [54usize, 55] {
        let mut head_split_sink = OutputSink::new(
            OutputSinkConfig::default()
                .with_inline_budget(48, 24)
                .with_artifact_cap(256, 64)
                .with_spill(scratch.path(), "head-boundary")
                .with_redactor(Arc::clone(&redactor)),
        );
        // `prefix_len` bytes of prefix + 28-byte secret -> straddles byte 64 directly!
        head_split_sink.push_str(&"H".repeat(prefix_len));
        head_split_sink.push_str("BOUNDARY_SECRET_");
        head_split_sink.push_str("TOKEN_XYZ987");
        head_split_sink.push_str(&"M".repeat(400));
        head_split_sink.push_str("\nFINAL_TAIL_MARKER\n");
        let split_summary = head_split_sink.finish();
        let split_disk = fs::read_to_string(split_summary.artifact_path.expect("path"))
            .expect("read split spill");
        assert!(
            !split_disk.contains("BOUNDARY_SECRET"),
            "secret prefix leaked into artifact head (prefix_len={prefix_len}): {split_disk}"
        );
        assert!(
            !split_disk.contains("TOKEN_XYZ987"),
            "secret suffix leaked into artifact (prefix_len={prefix_len}): {split_disk}"
        );
        if prefix_len == 54 {
            assert!(split_disk.contains("[REDACTED]"), "disk={split_disk}");
        } else {
            assert!(split_disk.contains("[REDACTED"), "disk={split_disk}");
        }
        assert!(
            split_disk.contains("[ARTIFACT TRUNCATED:"),
            "disk={split_disk}"
        );
        assert!(
            split_disk.contains("FINAL_TAIL_MARKER"),
            "disk={split_disk}"
        );
    }
}

#[test]
fn small_output_does_not_create_spill_file() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let mut sink = OutputSink::new(
        OutputSinkConfig::default()
            .with_inline_budget(4096, 1024)
            .with_spill(scratch.path(), "small-run")
            .with_redactor(sample_redactor()),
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
            .with_redactor(sample_redactor()),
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
fn a_column_cut_by_a_chunk_as_short_as_its_marker_spills_the_original_text() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let mut config = OutputSinkConfig::default()
        .with_inline_budget(4096, 0)
        .with_spill(scratch.path(), "short-cut")
        .with_redactor(sample_redactor());
    config.max_columns = 23;
    let mut sink = OutputSink::new(config);
    for chunk in ["key=SECRET_API_KEY_12", "34", "5", " end\n", "next\n"] {
        sink.push_str(chunk);
    }

    let summary = sink.finish();
    let path = summary.artifact_path.expect("a cut column spills");
    let disk_text = fs::read_to_string(path).expect("read spill");
    assert_eq!(disk_text, "key=[REDACTED] end\nnext\n");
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

#[test]
fn text_stays_in_order_when_a_character_does_not_fit_into_the_head() {
    let config = OutputSinkConfig::default().with_inline_budget(8, 2);
    let mut sink = OutputSink::new(config);
    sink.push_str("\u{20ac}");
    sink.push_str("x");
    assert_eq!(sink.finish().output, "\u{20ac}x");
}
