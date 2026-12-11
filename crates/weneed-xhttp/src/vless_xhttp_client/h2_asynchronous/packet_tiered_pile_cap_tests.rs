// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[test]
fn unset_or_invalid_keeps_soft_overflow_default() {
    for raw in [
        None,
        Some(""),
        Some("  "),
        Some("abc"),
        Some("0"),
        Some("-3"),
        Some("1.5"),
    ] {
        assert_eq!(
            super::endpoint_types::parse_packet_tiered_pile_cap(raw),
            None,
            "raw={raw:?}"
        );
    }
}

#[test]
fn positive_integer_enables_tiered_prototype() {
    assert_eq!(super::endpoint_types::parse_packet_tiered_pile_cap(Some("128")), Some(128));
    assert_eq!(super::endpoint_types::parse_packet_tiered_pile_cap(Some(" 64 ")), Some(64));
    assert_eq!(super::endpoint_types::parse_packet_tiered_pile_cap(Some("1")), Some(1));
}
