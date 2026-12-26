use arcmax::codec::filters::{
    dispack::{dis_filter, dis_unfilter}, traits::Filter, DispackFilter, DispackOptions,
};

fn check(bytes: &[u8], origin: u32) {
    let encoded = dis_filter(bytes, origin);
    let mut decoded = vec![];
    dis_unfilter(&encoded, &mut decoded, origin).unwrap();
    assert_eq!(decoded, bytes);
}

#[test]
fn public_filter_api() {
    let defaults = DispackOptions::default();
    assert_eq!(defaults.origin, 0x0040_1000);
    assert_eq!(defaults.min_executable_score, 64);
    let opts = DispackOptions {
        origin: u32::MAX - 2,
        min_executable_score: 0,
    };
    let input = [0xc3, 0xcc, 0xf1, 0xe8, 9, 0, 0, 0, 0xe9, 1, 0, 0, 0, 0xc2];
    let mut filter = DispackFilter::new(opts);
    assert_eq!(filter.name(), "dispack");
    let mut blob = Vec::new();
    filter.encode(&input, &mut blob).unwrap();
    assert_eq!(blob, dis_filter(&input, opts.origin));
    let mut result = Vec::new();
    filter.decode(&blob, &mut result).unwrap();
    assert_eq!(result, input);
}

#[test]
fn every_opcode_and_modrm() {
    for prefix in [&[][..], &[0x66], &[0x0f], &[0x66, 0x0f]] {
        let mut buf = prefix.to_vec();
        let i = prefix.len();
        buf.extend_from_slice(&[
            0, 0, 0x25, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xff, 0x90,
        ]);
        for pair in 0u16..=u16::MAX {
            buf[i..i + 2].copy_from_slice(&pair.to_be_bytes());
            check(&buf, 0xffff_fff8);
        }
    }
}

#[test]
fn random_and_partial_instructions() {
    let mut data = vec![0; 131072];
    let mut state = 1u32;
    for byte in &mut data {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state as u8;
    }
    for n in (0..=100).chain([511, 4095, 16384, 131072]) {
        check(&data[..n], state.wrapping_add(n as u32));
    }
    for end in 0..=12 {
        check(
            &[0x66, 0x0f, 0x70, 0x84, 0x25, 1, 2, 3, 4, 0xff, 0xf7, 0x08][..end],
            0,
        );
    }
}

#[test]
fn reject_invalid_streams() {
    for bytes in [
        &[0x0f, 0xff][..],
        &[0xf6, 0x08],
        &[0xf7, 0x08],
        &[0xfe, 0x10],
        &[0xff, 0x18],
        &[0xff, 0x28],
        &[0xff, 0x38],
        &[0x66, 0xce],
        &[0x66, 0xf1],
        &[0x66],
        &[0x0f],
        &[0xf1],
        &[0xce],
        &[0xe8],
    ] {
        let mut data = vec![0; 76];
        data[0] = bytes.len() as u8;
        data.extend_from_slice(bytes);
        let mut dst = vec![0xa5];
        assert!(dis_unfilter(&data, &mut dst, 42).is_err(), "{bytes:x?}");
        assert_eq!(dst, [0xa5]);
    }
    let data = dis_filter(
        &[
            0x66, 0xb9, 1, 2, 0x8b, 0x04, 0x25, 0xaa, 0xbb, 0xcc, 0xdd, 0xc3,
        ],
        0,
    );
    for n in 0..data.len() {
        assert!(dis_unfilter(&data[..n], &mut Vec::new(), 0).is_err());
    }
    for i in 0..19 {
        let mut bad = data.clone();
        bad[i * 4..i * 4 + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(dis_unfilter(&bad, &mut Vec::new(), 0).is_err());
    }
    let mut extra = data;
    extra[18 * 4] = 1;
    extra.push(0);
    assert!(dis_unfilter(&extra, &mut Vec::new(), 0).is_err());
}
