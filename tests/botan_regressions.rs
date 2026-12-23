// Exercise the complete path from a .plzn session to Botan's per-connection
// config, including the CLI's chain resolution and result classification.
use plzn::shim::ShimKind;
use serde_json::Value;
use std::process::Command;

fn run_case(source: &str, statuses: &[&str]) -> Option<Vec<Value>> {
    let shim = ShimKind::Botan.binary_path()?;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("case.plzn");
    std::fs::write(&path, source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_plzn"))
        .args(["run", "--json", "--shim"])
        .arg(shim)
        .arg(path)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["type"] == "case")
        .collect();
    assert_eq!(
        rows.iter()
            .map(|r| r["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        statuses,
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.success(), !statuses.contains(&"fail"));
    Some(rows)
}

#[test]
fn unsupported_later_session_is_caught_before_the_first_handshake() {
    let Some(rows) = run_case(
        r#"
plzn tls "botan/check-all-sessions" {
  syntax 1.3
  chain: [default]
  uut client { versions: [tls12] }
  session initial {
    flow handshake { close }
    expect ok
  }
  session later {
    uut { extended_master_secret: off }
    flow handshake { close }
    expect ok
  }
}
"#,
        &["skip"],
    ) else {
        return;
    };
    assert_eq!(rows[0]["shim"]["case"], "unsupported_config");
    assert!(
        rows[0]["shim"]["detail"]
            .as_str()
            .unwrap()
            .contains("extended_master_secret")
    );
}

#[test]
fn later_policy_disables_resumption() {
    run_case(
        r#"
plzn tls "botan/disable-tickets" {
  syntax 1.3
  chain: [default]
  uut server { versions: [tls12] }
  session initial {
    flow handshake { close }
    expect ok
  }
  session later [resumes: initial] {
    uut { session_tickets: 0 }
    flow handshake {
      send AppData
      recv AppData
    }
    assert resumed == false
    expect ok
  }
}
"#,
        &["pass", "pass"],
    );
}

#[test]
fn exporter_is_still_requested_with_a_session_policy() {
    run_case(
        r#"
plzn tls "botan/exporter" {
  syntax 1.3
  chain: [default]
  uut server { versions: [tls13] }
  session initial {
    flow handshake {
      recv NewSessionTicket
      close
    }
    expect ok
  }
  session later [resumes: initial] {
    uut { session_tickets: 1 }
    flow handshake {
      recv Exporter { label: "label", context: "context", length: 32 }
    }
    assert resumed == true
    expect ok
  }
}
"#,
        &["pass", "pass"],
    );
}

#[test]
fn later_expected_alert_cannot_erase_alpn_mismatch() {
    let Some(rows) = run_case(
        r#"
plzn tls "botan/check-before-alert" {
  syntax 1.0
  chain: [default]
  uut client {
    versions: [tls13]
    alpn_advertise: ["foo", "bar"]
    expect_alpn: "bar"
  }
  flow handshake {
    send EncryptedExtensions { +ext alpn = "foo" }
    send AppData
    recv AppData
    send KeyUpdate { request_update: 0x03 }
    send AppData
    recv AppData
  }
  expect alert fatal/illegal_parameter
}
"#,
        &["fail"],
    ) else {
        return;
    };
    assert_eq!(rows[0]["shim"]["case"], "expectation_mismatch");
    assert!(
        rows[0]["shim"]["detail"]
            .as_str()
            .unwrap()
            .contains("alpn mismatch")
    );
}

#[test]
fn unknown_psk_cannot_fall_back_to_a_placeholder_certificate() {
    let Some(rows) = run_case(
        r#"
plzn tls "botan/no-server-chain" {
  syntax 1.0
  chain: []
  psk {
    identity: "plzn-psk-id"
    secret: "6f6c6f6c6f6c6f6c"
  }
  uut client {
    versions: [tls13]
    psk_identity: "someone-else"
  }
  flow handshake {
    send AppData
    recv AppData
  }
  expect ok
}
"#,
        &["fail"],
    ) else {
        return;
    };
    assert!(
        rows[0]["observed"]
            .as_str()
            .unwrap()
            .contains("no PSK selected")
    );
}

#[test]
fn changed_omitted_or_added_sni_falls_back_to_full_handshake() {
    let omit = "send ClientHello { -ext server_name }";
    let change = r#"send ClientHello { +ext server_name = "other.invalid" }"#;
    for (first, second) in [("", change), ("", omit), (omit, "")] {
        run_case(
            &format!(
                r#"
plzn tls "botan/ticket-sni-binding" {{
  syntax 1.0
  chain: [default]
  uut server {{ versions: [tls13] }}
  session initial {{
    flow handshake {{
      {first}
      recv NewSessionTicket
      close
    }}
    expect ok
  }}
  session later [resumes: initial] {{
    flow handshake {{
      {second}
      recv ServerHello {{ lacks_ext: pre_shared_key }}
      send AppData
      recv AppData
    }}
    assert resumed == false
    expect ok
  }}
}}
"#
            ),
            &["pass", "pass"],
        );
    }
}
