// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;

use serde_json::{Value, json};

use super::common::{self, Config, Events, HTTP_HOST, TARGET_DOMAIN, TLS_NAME, UUID};

pub fn materials(config: &Config, events: &Events) -> io::Result<()> {
    let generated =
        rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned(), "127.0.0.1".to_owned()])
            .map_err(io::Error::other)?;
    let certificate = pem("CERTIFICATE", generated.cert.der());
    let key = pem("PRIVATE KEY", &generated.signing_key.serialize_der());
    write_material(&config.certificate_file, &certificate)?;
    write_material(&config.key_file, &key)?;
    let seed = [0x6b; 64];
    let public =
        weneed_vless_encryption::mlkem768_public_key_from_seed(&seed).map_err(io::Error::other)?;
    common::write_new(
        &config.material_file,
        &json!({
            "scope":"fresh qualification certificate and public static test seed",
            "client_encryption":format!("mlkem768x25519plus.native.0rtt.100-35-35.{}",base64(public.as_ref(),true)),
            "server_decryption":format!("mlkem768x25519plus.native.60s.100-35-35.{}",base64(&seed,true)),
            "tls_name":TLS_NAME
        }),
    )?;
    events.emit("MATERIALS",json!({"certificate_file":config.certificate_file,"key_file":config.key_file,"material_file":config.material_file,"test_material":true}));
    Ok(())
}

fn write_material(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(bytes)
}

fn pem(label: &str, bytes: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64(bytes, false)
    )
    .into_bytes()
}

fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(alphabet[usize::from(a >> 2)]));
        output.push(char::from(alphabet[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(alphabet[usize::from((b & 15) << 2 | c >> 6)]));
        } else if !url {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(alphabet[usize::from(c & 63)]));
        } else if !url {
            output.push('=');
        }
    }
    output
}

fn stream(config: &Config, server: bool) -> Value {
    let mut stream = json!({"network":"websocket","security":"none","wsSettings":{
        "path":if server{"/ws-resource?token=resource"}else{"/ws-resource?token=resource&ed=4096"},
        "host":HTTP_HOST,"heartbeatPeriod":1,
    }});
    if !server {
        stream["wsSettings"]["headers"] = json!({"User-Agent":"ws-resource-qualification"});
    }
    if config.profile == "wss-vision" {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = if server {
            json!({"minVersion":"1.3","maxVersion":"1.3","alpn":["http/1.1"],
            "certificates":[{"certificateFile":config.certificate_file,"keyFile":config.key_file}]})
        } else {
            json!({"serverName":TLS_NAME,"minVersion":"1.3","maxVersion":"1.3","alpn":["http/1.1"],"rootCertificates":[config.certificate_file]})
        };
    }
    stream
}

pub fn core_config(config: &Config) -> io::Result<Value> {
    let server = config.role == "server";
    let complex = config.profile == "wss-vision";
    let material: Value =
        serde_json::from_slice(&std::fs::read(&config.material_file)?).map_err(io::Error::other)?;
    let suite = if complex {
        common::text(
            &material,
            if server {
                "server_decryption"
            } else {
                "client_encryption"
            },
        )?
    } else {
        "none"
    };
    let flow = if complex { "xtls-rprx-vision" } else { "" };
    Ok(if server {
        json!({
            "inbounds":[{"tag":"ws-server","listen":"127.0.0.1","port":config.server.port(),"protocol":"vless",
                "settings":{"decryption":suite,"clients":[{"id":UUID,"flow":flow}]},"streamSettings":stream(config,true)}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],
            "dns":{"hosts":{(format!("full:{TARGET_DOMAIN}")):"127.0.0.1"}},
            "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"direct"}]}
        })
    } else {
        json!({
            "inbounds":[{"tag":"ws-socks","listen":"127.0.0.1","port":config.socks.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"ws","protocol":"vless",
                "settings":{"address":config.server.ip().to_string(),"port":config.server.port(),"id":UUID,"encryption":suite,"flow":flow},
                "streamSettings":stream(config,false)}],
            "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"ws"}]}
        })
    })
}
