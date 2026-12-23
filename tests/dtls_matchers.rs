//! `recv ... { matchers }` must be enforced by the DTLS drivers exactly as by
//! the TLS drivers. Regression for a bug where both DTLS drivers stored the
//! matchers and never applied them, so a wrong `cipher_suite` or `has_ext`
//! passed silently. Runs the CLI against the Botan shim (DTLS-capable); skipped
//! when the shim is not built.

use plzn::shim::ShimKind;
use std::process::Command;

fn run_case(name: &str, src: &str) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(format!("{}.plzn", name));
    std::fs::write(&path, src).expect("write case");
    let out = Command::new(env!("CARGO_BIN_EXE_plzn"))
        .args(["run", "--shim"])
        .arg(ShimKind::Botan.binary_path().expect("Botan shim path"))
        .arg("-v")
        .arg(&path)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("spawn plzn");
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

const CLIENT_SIDE: &str = r#"
plzn tls "dtls-matchers/client-side" {
  syntax 1.0
  chain: [ecdsa_p256]
  uut server {
    versions: [dtls12]
  }
  peer { capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }
  flow handshake {
    recv ServerHello { cipher_suite: CIPHER }
    send AppData
    recv AppData
  }
  expect ok
}
"#;

const SERVER_SIDE: &str = r#"
plzn tls "dtls-matchers/server-side" {
  syntax 1.0
  chain: [ecdsa_p256]
  uut client {
    versions: [dtls12]
  }
  peer { capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }
  flow handshake {
    recv ClientHello { has_ext: EXT }
    send AppData
    recv AppData
  }
  expect ok
}
"#;

#[test]
fn dtls_client_applies_server_hello_matchers() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let ok = run_case(
        "sh-right",
        &CLIENT_SIDE.replace("CIPHER", "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    );
    assert!(ok.contains("[PASS]"), "right matcher should pass:\n{}", ok);
    let bad = run_case(
        "sh-wrong",
        &CLIENT_SIDE.replace("CIPHER", "AES_128_GCM_SHA256"),
    );
    assert!(
        bad.contains("[FAIL]"),
        "wrong matcher should fail:\n{}",
        bad
    );
    assert!(
        bad.contains("recv matcher failed: ServerHello.cipher_suite"),
        "failure must name the matcher:\n{}",
        bad
    );
}

/// The cookie exchange of RFC 6347 4.2.1, message by message.
const SEQUENCES: &str = r#"
plzn tls "dtls-matchers/sequences" {
  syntax 1.2
  chain: [ecdsa_p256]
  uut server {
    versions: [dtls12]
    dtls_require_cookie: COOKIE
  }
  peer { capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }
  flow {
    send ClientHello
    recv HelloVerifyRequest { HVR }
    send ClientHello
    recv ServerHello { SH }
    recv ServerHelloDone
    send ClientKeyExchange
    send ChangeCipherSpec
    send Finished
    recv ChangeCipherSpec
    recv Finished
    send AppData
    recv AppData
  }
  expect ok
}
"#;

fn sequences_case(cookie: &str, hvr: &str, sh: &str) -> String {
    SEQUENCES
        .replace("COOKIE", cookie)
        .replace("HVR", hvr)
        .replace("SH", sh)
}

#[test]
fn dtls_client_applies_sequence_matchers() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let right_hvr = "record_seq: 0, message_seq: 0";
    let right_sh = "record_seq: 1, message_seq: 1";

    let ok = run_case("seq-right", &sequences_case("true", right_hvr, right_sh));
    assert!(ok.contains("[PASS]"), "right matchers should pass:\n{}", ok);

    for (name, hvr, sh, failure) in [
        (
            "hvr-record",
            "record_seq: 1, message_seq: 0",
            right_sh,
            "HelloVerifyRequest.record_seq expected 1, got 0",
        ),
        (
            "hvr-message",
            "record_seq: 0, message_seq: 1",
            right_sh,
            "HelloVerifyRequest.message_seq expected 1, got 0",
        ),
        (
            "sh-record",
            right_hvr,
            "record_seq: 0, message_seq: 1",
            "ServerHello.record_seq expected 0, got 1",
        ),
        (
            "sh-message",
            right_hvr,
            "record_seq: 1, message_seq: 0",
            "ServerHello.message_seq expected 0, got 1",
        ),
    ] {
        let bad = run_case(name, &sequences_case("true", hvr, sh));
        assert!(bad.contains("[FAIL]"), "{name} should fail:\n{bad}");
        assert!(
            bad.contains(&format!("recv matcher failed: {failure}")),
            "{name} must name the matcher:\n{bad}"
        );
    }
}

#[test]
fn a_matched_hello_verify_request_has_to_arrive() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    // Without matchers the step puts up with a server that asks for no cookie
    // and answers the first ClientHello with its ServerHello.
    let tolerant = SEQUENCES
        .replace("COOKIE", "false")
        .replace(" { HVR }", "")
        .replace("SH", "record_seq: 0, message_seq: 0");
    let ok = run_case("hvr-absent", &tolerant);
    assert!(ok.contains("[PASS]"), "a bare step should pass:\n{}", ok);

    let bad = run_case(
        "hvr-required",
        &sequences_case("false", "message_seq: 0", "message_seq: 0"),
    );
    assert!(
        bad.contains("[FAIL]"),
        "a matcher on a HelloVerifyRequest that never came should fail:\n{bad}"
    );
    assert!(
        bad.contains(
            "recv matcher failed: HelloVerifyRequest.message expected a HelloVerifyRequest, got a ServerHello"
        ),
        "failure must say what arrived:\n{bad}"
    );
}

/// The server's cookie secret changes while the client holds a cookie, and
/// the client's first ClientHello arrives again. The HelloVerifyRequest it
/// draws has a cookie under the new secret. Whether plzn's client took that
/// cookie shows in the next exchange: the old one earns another
/// HelloVerifyRequest, the new one a ServerHello.
const UNADOPTED: &str = r#"
plzn tls "dtls-matchers/unadopted" {
  syntax 1.3
  chain: [ecdsa_p256]
  uut server {
    versions: [dtls12]
    dtls_require_cookie: true
  }
  peer { capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }
  flow {
    send ClientHello
    recv HelloVerifyRequest
    rotate_cookie_secret
    replay_flight 1
    recv HelloVerifyRequest { ADOPT }
    send ClientHello
    recv HelloVerifyRequest { message_seq: 1 }
    send ClientHello
    recv ServerHello
    recv ServerHelloDone
    send ClientKeyExchange
    send ChangeCipherSpec
    send Finished
    recv ChangeCipherSpec
    recv Finished
    send AppData
    recv AppData
  }
  expect ok
}
"#;

#[test]
fn an_unadopted_hello_verify_request_leaves_the_client_alone() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let ok = run_case(
        "unadopted",
        &UNADOPTED.replace("ADOPT", "adopt: false, message_seq: 0"),
    );
    assert!(
        ok.contains("[PASS]"),
        "the client keeps its first cookie:\n{}",
        ok
    );

    // Adopted, the new cookie is good and no third HelloVerifyRequest comes.
    for adopt in ["adopt: true", "message_seq: 0"] {
        let adopted = run_case("adopted", &UNADOPTED.replace("ADOPT", adopt));
        assert!(
            adopted.contains("[FAIL]")
                && adopted.contains("expected a HelloVerifyRequest, got a ServerHello"),
            "`{}` takes the new cookie:\n{}",
            adopt,
            adopted
        );
    }

    // The matchers still apply, and something else in its place is not let by.
    let wrong = run_case(
        "unadopted-wrong-seq",
        &UNADOPTED.replace("ADOPT", "adopt: false, message_seq: 7"),
    );
    assert!(
        wrong.contains("HelloVerifyRequest.message_seq expected 7, got 0"),
        "{}",
        wrong
    );
    let absent = run_case(
        "unadopted-absent",
        &UNADOPTED.replace(
            "    rotate_cookie_secret\n    replay_flight 1\n    recv HelloVerifyRequest { ADOPT }\n    send ClientHello\n    recv HelloVerifyRequest { message_seq: 1 }\n",
            "",
        )
        .replace(
            "    recv ServerHello\n",
            "    recv HelloVerifyRequest { adopt: false }\n    recv ServerHello\n",
        ),
    );
    assert!(
        absent.contains("[FAIL]")
            && absent.contains("expected a HelloVerifyRequest, got ServerHello (message_seq"),
        "{}",
        absent
    );
}

/// `retransmit_flight` stands for the client's retransmission timer, which
/// resends a handshake flight and never application data. After a round of
/// application data it is still the final flight that goes out again, and
/// the server answers that with its own (RFC 6347 4.2.4).
#[test]
fn retransmit_flight_resends_the_handshake_flight_after_application_data() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let out = run_case(
        "retransmit-after-app-data",
        r#"
plzn tls "dtls-matchers/retransmit-after-app-data" {
  syntax 1.0
  chain: [ecdsa_p256]
  uut server {
    versions: [dtls12]
  }
  peer { capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }
  flow handshake {
    send AppData
    recv AppData
    retransmit_flight
    expect_retransmit
    wait 100ms
  }
  assert app_data_records == 1
  expect ok
}
"#,
    );
    assert!(out.contains("[PASS]"), "{}", out);
}

#[test]
fn post_flow_drain_counts_unread_replies() {
    if ShimKind::Botan.binary_path().is_none() {
        return;
    }
    // The second datagram is only read by the automatic drain. Exercise
    // both roles, including the server that buffers its writes until flush.
    for role in ["client", "server"] {
        let src = format!(
            r#"
plzn tls "dtls-matchers/unread-reply" {{
  syntax 1.0
  chain: [ecdsa_p256]
  uut {role} {{ versions: [dtls12] }}
  flow handshake {{
    send AppData
    recv AppData
    send AppData
  }}
  assert app_data_records == 1
  expect ok
}}
"#
        );
        let out = run_case("unread-reply", &src);
        assert!(
            out.contains("[FAIL]") && out.contains("app_data_records == 2"),
            "{out}"
        );
    }
}

#[test]
fn expect_silence_sees_what_no_step_has_read() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let case = |flow: &str| {
        format!(
            "plzn tls \"dtls-matchers/silence\" {{\n  syntax 1.2\n  chain: [ecdsa_p256]\n  \
             uut server {{ versions: [dtls12] }}\n  \
             peer {{ capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }}\n  \
             {flow}\n  expect ok\n}}\n"
        )
    };

    // Nothing is outstanding once the handshake is over, nor after an
    // application data round trip.
    let ok = run_case(
        "silence-holds",
        &case(
            "flow handshake after recv Finished {\n    expect silence\n    send AppData\n    \
             recv AppData\n    expect silence\n  }",
        ),
    );
    assert!(ok.contains("[PASS]"), "silence should hold:\n{}", ok);

    // The rest of the server's flight is still to be read
    let bad = run_case(
        "silence-broken",
        &case(
            "flow {\n    send ClientHello\n    recv HelloVerifyRequest\n    send ClientHello\n    \
             recv ServerHello\n    expect silence\n  }",
        ),
    );
    assert!(bad.contains("[FAIL]"), "unread records should fail:\n{bad}");
    assert!(
        bad.contains("expected silence, but the peer sent something no step has read"),
        "failure must say why:\n{bad}"
    );
}

#[test]
fn wait_fails_on_what_the_peer_sends() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let case = |flow: &str| {
        format!(
            "plzn tls \"dtls-matchers/wait\" {{\n  syntax 1.0\n  chain: [ecdsa_p256]\n  \
             uut server {{ versions: [dtls12] }}\n  \
             peer {{ capabilities: [ecdhe_ecdsa, aes128_gcm_sha256] }}\n  \
             {flow}\n  expect ok\n}}\n"
        )
    };

    // A server with nothing to say stays quiet through a wait, before and
    // after an application data round trip.
    let ok = run_case(
        "wait-holds",
        &case(
            "flow handshake {\n    wait 100ms\n    send AppData\n    recv AppData\n    \
             wait 100ms\n  }",
        ),
    );
    assert!(ok.contains("[PASS]"), "a quiet wait should pass:\n{}", ok);

    // A retransmitted final flight is answered with the server's own (RFC
    // 6347 4.2.4). A wait that let that by would show nothing about a server
    // that is meant to stay quiet.
    let bad = run_case(
        "wait-retransmission",
        &case("flow handshake {\n    retransmit_flight\n    wait 200ms\n  }"),
    );
    assert!(
        bad.contains("[FAIL]"),
        "a retransmission should fail a wait:\n{bad}"
    );
    assert!(
        bad.contains(
            "expected silence during the wait, but the peer sent something no step has read"
        ) && bad.contains("ChangeCipherSpec"),
        "failure must say what came:\n{bad}"
    );

    // What was already off the wire and unread when the wait began counts too
    let bad = run_case(
        "wait-unread",
        &case(
            "flow {\n    send ClientHello\n    recv HelloVerifyRequest\n    send ClientHello\n    \
             recv ServerHello\n    wait 100ms\n  }",
        ),
    );
    assert!(bad.contains("[FAIL]"), "unread records should fail:\n{bad}");
    assert!(
        bad.contains("ServerHelloDone (message_seq"),
        "failure must name the unread messages:\n{bad}"
    );
}

#[test]
fn dtls_server_applies_client_hello_matchers() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    // supported_groups is in every ECDHE ClientHello; 0x9999 never is.
    let ok = run_case("ch-right", &SERVER_SIDE.replace("EXT", "supported_groups"));
    assert!(ok.contains("[PASS]"), "right matcher should pass:\n{}", ok);
    let bad = run_case("ch-wrong", &SERVER_SIDE.replace("EXT", "0x9999"));
    assert!(
        bad.contains("[FAIL]"),
        "wrong matcher should fail:\n{}",
        bad
    );
    assert!(
        bad.contains("recv matcher failed: ClientHello.has_ext"),
        "failure must name the matcher:\n{}",
        bad
    );
}

#[test]
fn dtls_server_applies_client_certificate_matchers() {
    if ShimKind::Botan.binary_path().is_none() {
        eprintln!("SKIP: botan shim not built");
        return;
    }
    let source = include_str!("../suite/dtls/dtls12_client_auth_no_cert.plzn");
    let ok = run_case("empty-certificate", source);
    assert!(ok.contains("[PASS]"), "empty certificate flow:\n{ok}");
    for (name, source) in [
        (
            "empty-wrong-count",
            source.replace("entries: 0", "entries: 1"),
        ),
        (
            "nonempty-wrong-count",
            source.replace("client_cert: none", "client_cert: valid"),
        ),
    ] {
        let bad = run_case(name, &source);
        assert!(bad.contains("[FAIL]"), "wrong matcher should fail:\n{bad}");
        assert!(
            bad.contains("recv matcher failed: Certificate.entries"),
            "failure must name the matcher:\n{bad}"
        );
    }
}
