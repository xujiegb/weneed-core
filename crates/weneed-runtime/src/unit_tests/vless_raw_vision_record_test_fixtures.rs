// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![content_type, version[0], version[1]];
    wire.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}
fn tls_handshake(handshake_type: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = vec![handshake_type, length[1], length[2], length[3]];
    out.extend_from_slice(body);
    out
}
/// `ClientHello` 形：版本 03 03，随机数 32×0x11，会话 ID 长 0，密码套件 0x1301，压缩 0；
/// 扩展为支持版本（类型 0x002b，长 5）：04 03 04 03 03（候选 0x0304 与 0x0303）。
pub(crate) fn tls13_client_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x01], &tls_handshake(1, &body))
}
/// `ServerHello` 形：版本 03 03，随机数 32×0x22，会话 ID 长 0，密码套件 0x1301，压缩 0；
/// 扩展为支持版本（类型 0x002b，长 2）：03 04（TLS 1.3，direct cipher）。
pub(crate) fn tls13_server_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x03], &tls_handshake(2, &body))
}
/// `application_data` 记录：`17 03 03 LLLL` | payload（边界跟踪器认此为完整应用记录，
/// writer.rs:186-257）。
pub(crate) fn tls13_app_record(payload: &[u8]) -> Vec<u8> {
    tls_record(23, [0x03, 0x03], payload)
}
