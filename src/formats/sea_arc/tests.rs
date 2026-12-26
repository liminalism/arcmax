use super::*;
use std::io::Cursor;

fn build_sea_entry(name: &str, method: u8, payload: &[u8], orig: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(ARC_MARKER);
    out.push(method);
    let mut name_buf = [0u8; 13];
    let bytes = name.as_bytes();
    name_buf[..bytes.len().min(12)].copy_from_slice(&bytes[..bytes.len().min(12)]);
    out.extend_from_slice(&name_buf);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc16_arc(orig).to_le_bytes());
    if method >= 2 {
        out.extend_from_slice(&(orig.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn finish_sea_archive(mut data: Vec<u8>) -> Vec<u8> {
    data.push(ARC_MARKER);
    data.push(0);
    data
}

#[test]
fn sea_arc_stored_and_rle90_roundtrip() {
    let orig1 = b"Hello SEA ARC stored file!".to_vec();
    let orig2 = b"AAAAA\x90Z".to_vec();
    let packed2 = vec![b'A', DLE, 5, DLE, 0, b'Z'];

    let mut arc = Vec::new();
    arc.extend_from_slice(&build_sea_entry("HELLO.TXT", 2, &orig1, &orig1));
    arc.extend_from_slice(&build_sea_entry("PACKED.BIN", 3, &packed2, &orig2));
    let arc = finish_sea_archive(arc);

    assert!(SeaArcReader::probe(&mut Cursor::new(&arc)));
    let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
    assert_eq!(reader.entries().len(), 2);
    assert_eq!(reader.extract_entry(0).unwrap(), orig1);
    assert_eq!(reader.extract_entry(1).unwrap(), orig2);
}

#[test]
fn sea_arc_squashed_method9_decodes_lzw() {
    let codes: [u16; 4] = [65, 66, 257, 257];
    let mut bits: u64 = 0;
    let mut bit_len = 0u32;
    let mut payload = Vec::new();
    for &c in &codes {
        bits |= (c as u64) << bit_len;
        bit_len += 9;
        while bit_len >= 8 {
            payload.push((bits & 0xFF) as u8);
            bits >>= 8;
            bit_len -= 8;
        }
    }
    if bit_len > 0 {
        payload.push((bits & 0xFF) as u8);
    }

    let orig = b"ABABAB";
    let arc = finish_sea_archive(build_sea_entry("SQUASH.TXT", 9, &payload, orig));

    let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
    assert_eq!(reader.extract_entry(0).unwrap(), orig);
}

#[test]
fn sea_arc_crunched_method8_decodes_lzw_plus_rle90() {
    let codes: [u16; 3] = [b'A' as u16, DLE as u16, 5];
    let mut bits: u64 = 0;
    let mut bit_len = 0u32;
    let mut payload = vec![12u8];
    for &c in &codes {
        bits |= (c as u64) << bit_len;
        bit_len += 9;
        while bit_len >= 8 {
            payload.push((bits & 0xFF) as u8);
            bits >>= 8;
            bit_len -= 8;
        }
    }
    if bit_len > 0 {
        payload.push((bits & 0xFF) as u8);
    }

    let orig = b"AAAAA";
    let arc = finish_sea_archive(build_sea_entry("CRUNCH.TXT", 8, &payload, orig));

    let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
    assert_eq!(reader.extract_entry(0).unwrap(), orig);
}

fn stored(name: &str, data: &[u8]) -> Vec<u8> {
    build_sea_entry(name, 2, data, data)
}

fn folder(name: &str, bytes: &[u8]) -> Vec<u8> {
    build_sea_entry(name, 30, bytes, &[])
}

#[test]
fn directories_keep_their_own_offsets_and_names() {
    let mut inner = stored("X", b"deep");
    inner.extend([ARC_MARKER, 31]);
    let mut outer = folder("SUB", &inner);
    outer.extend(stored("Y", b"middle"));
    let mut archive = folder("DIR\\", &outer);
    archive.extend([ARC_MARKER, 31]);
    archive.extend(stored("Z", b"root"));
    assert!(SeaArcReader::probe(&mut Cursor::new(&archive)));
    let mut reader = SeaArcReader::open(Cursor::new(archive)).unwrap();
    let paths: Vec<_> = reader.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(paths, ["DIR/SUB/X", "DIR/Y", "Z"]);
    assert_eq!(reader.extract_entry(2).unwrap(), b"root");
    assert_eq!(reader.extract_entry(0).unwrap(), b"deep");
    assert_eq!(reader.extract_entry(1).unwrap(), b"middle");
    assert!(reader.extract_entry(3).is_err());
    assert_eq!(reader.verify_all().unwrap(), (3, 14));
}

#[test]
fn subarchives_stop_at_their_own_end_marker() {
    let mut data = finish_sea_archive(stored("ITEM", b"a"));
    data.extend([1; 17]);
    let mut archive = folder("DIR", &data);
    archive.extend(stored("AFTER", b"b"));
    let mut reader = SeaArcReader::open(Cursor::new(archive)).unwrap();
    assert_eq!(reader.entries()[0].name, "DIR/ITEM");
    assert_eq!(reader.entries()[1].name, "AFTER");
    assert_eq!(reader.verify_all().unwrap(), (2, 2));
}

#[test]
fn directory_limits_apply_to_headers_payloads_and_depth() {
    let file = stored("A", b"a");
    for cut in [1, 15, 28, 29] {
        let mut partial = folder("DIR", &file[..cut]);
        partial.extend_from_slice(&file[cut..]);
        assert!(SeaArcReader::open(Cursor::new(partial)).is_err());
    }
    let mut nested = file;
    for _ in 0..32 {
        nested = folder("D", &nested);
    }
    let mut reader = SeaArcReader::open(Cursor::new(&nested)).unwrap();
    assert_eq!(reader.verify_all().unwrap(), (1, 1));
    assert!(SeaArcReader::open(Cursor::new(folder("D", &nested))).is_err());
}

#[test]
fn skipped_information_and_unsupported_files_do_not_hide_later_files() {
    let mut bytes = stored("ONE", b"1");
    for method in 20..=29 {
        bytes.extend(build_sea_entry("", method, &[ARC_MARKER, 0], &[]));
    }
    for method in [10, 11, 12, 19, 32, 127] {
        let record = build_sea_entry("UNKNOWN", method, &[0; 3], b"x");
        assert!(SeaArcReader::probe(&mut Cursor::new(&record)));
        bytes.extend(record);
    }
    bytes.extend(stored("TWO", b"2"));
    let mut reader = SeaArcReader::open(Cursor::new(bytes)).unwrap();
    let methods: Vec<_> = reader.entries().iter().map(|e| e.method).collect();
    assert_eq!(methods, [2, 10, 11, 12, 19, 32, 127, 2]);
    assert_eq!(reader.extract_entry(0).unwrap(), b"1");
    for index in 1..=6 {
        let error = reader.extract_entry(index).unwrap_err().to_string();
        assert!(error.contains("Unsupported"), "{error}");
    }
    assert_eq!(reader.extract_entry(7).unwrap(), b"2");
}

#[test]
fn exact_entry_boundary_or_end_marker_with_comments() {
    let old = build_sea_entry("A", 1, &[], &[]);
    assert!(SeaArcReader::probe(&mut Cursor::new(&old)));
    let mut reader = SeaArcReader::open(Cursor::new(&old)).unwrap();
    assert_eq!(reader.verify_all().unwrap(), (1, 0));
    let mut archive = finish_sea_archive(old);
    archive.extend(stored("JUNK", b"ignored"));
    archive.extend([0xcc; 128]);
    let mut reader = SeaArcReader::open(Cursor::new(archive)).unwrap();
    assert_eq!(reader.verify_all().unwrap(), (1, 0));
}

#[test]
fn every_truncation_requires_a_complete_member() {
    let first = build_sea_entry("A", 3, b"A\x90\x05", b"AAAAA");
    let mut archive = first.clone();
    archive.extend(stored("B", b"next"));
    let archive = finish_sea_archive(archive);
    for cut in 0..=archive.len() {
        let got = SeaArcReader::open(Cursor::new(&archive[..cut]))
            .and_then(|mut reader| reader.verify_all());
        let valid = [first.len(), archive.len() - 2, archive.len()].contains(&cut);
        assert_eq!(got.is_ok(), valid, "cut at {cut}");
    }
}

#[test]
fn single_bit_changes_to_header_and_data() {
    let bytes = finish_sea_archive(build_sea_entry("F", 3, b"A\x90\x05B", b"AAAAAB"));
    for offset in 0..bytes.len() {
        for bit in 0..8 {
            let mut changed = bytes.clone();
            changed[offset] ^= 1 << bit;
            let verified =
                SeaArcReader::open(Cursor::new(changed)).and_then(|mut a| a.verify_all());
            let inert =
                matches!(offset, 2..=14 | 19..=22) || (offset == bytes.len() - 1 && bit == 7);
            assert_eq!(verified.is_ok(), inert, "byte {offset}, bit {bit}");
        }
    }
}

#[test]
fn untrusted_sizes_do_not_determine_allocations() {
    let mut bytes = stored("ONE", b"1");
    bytes[25..29].copy_from_slice(&u32::MAX.to_le_bytes());
    for method in [2, 3] {
        bytes[1] = method;
        let mut reader = SeaArcReader::open(Cursor::new(&bytes)).unwrap();
        let error = reader.extract_entry(0).unwrap_err().to_string();
        assert!(error.contains("Size mismatch"), "{error}");
    }
    bytes[15..19].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!SeaArcReader::probe(&mut Cursor::new(&bytes)));
    assert!(SeaArcReader::open(Cursor::new(bytes)).is_err());
}

fn extract(method: u8, data: &[u8], expected: &[u8]) -> ArcResult<Vec<u8>> {
    let entry = build_sea_entry("DATA", method, data, expected);
    SeaArcReader::open(Cursor::new(entry))?.extract_entry(0)
}

fn assert_damaged(method: u8, payload: &[u8], expected: &[u8], kind: &str) {
    let error = extract(method, payload, expected).unwrap_err().to_string();
    assert!(error.contains(kind), "{error}");
    assert!(error.contains("damaged or password-protected"), "{error}");
}

#[test]
fn empty_payloads_and_password_hints() {
    for method in 1..=9 {
        assert!(extract(method, &[], &[]).unwrap().is_empty());
    }
    assert_damaged(2, b"red", b"bed", "CRC-16");
    assert_damaged(3, b"ab", b"abc", "Size");
    assert_damaged(4, &[1, 0, 0], b"", "DATA");
    assert!(extract(11, &[], &[]).is_err());
}

#[test]
fn run_history_includes_initial_zero_and_escaped_marker() {
    let runs = [DLE, 3, b'x', DLE, 1, DLE, 0, DLE, 3];
    let expected = b"\0\0x\x90\x90\x90";
    assert_eq!(extract(3, &runs, expected).unwrap(), expected);
    assert_damaged(3, &[DLE], &[], "Trailing");
}

fn group9(codes: &[u16]) -> Vec<u8> {
    assert!(codes.len() <= 8);
    let mut bits = 0u128;
    for (index, &code) in codes.iter().enumerate() {
        bits |= u128::from(code) << (index * 9);
    }
    bits.to_le_bytes()[..(codes.len() * 9).div_ceil(8)].to_vec()
}

#[test]
fn expansion_limits_apply_after_run_decoding() {
    let bomb = [DLE, 255].repeat(65536);
    let entry = build_sea_entry("BOMB", 3, &bomb, b"X");
    let mut archive = SeaArcReader::open(Cursor::new(&entry)).unwrap();
    let error = archive.extract_entry(0).unwrap_err().to_string();
    assert!(error.contains("exceeds"), "{error}");
    assert!(archive.reader.position() < entry.len() as u64);
    let mut packed = vec![12];
    packed.extend(group9(&[88, 144, 255, 258]));
    assert_damaged(8, &packed, &[b'X'; 255], "exceeds");
    let mut escaped = vec![12];
    escaped.extend(group9(&[144, 0, 257]));
    assert_eq!(extract(8, &escaped, &[DLE; 2]).unwrap(), [DLE; 2]);
    assert_damaged(9, &group9(&[65, 257, 258]), b"AAAAA", "exceeds");
}

#[test]
fn static_codes_require_initialized_slots_or_the_exact_next_slot() {
    assert_damaged(5, &[0xd6, 0x60], b"", "first");
    assert_damaged(5, &[0x0a, 0x5d, 0x66], b"AAA", "forward");
    assert_damaged(6, &[0x0a], b"", "Truncated");
    assert_eq!(extract(5, &[0x0a, 0x5f], b"A").unwrap(), b"A");
}

#[test]
fn dynamic_clear_discards_padding_and_resets_the_dictionary() {
    let mut bytes = group9(&[65, 257, 256]);
    bytes.resize(9, 0xff);
    let mut invalid = bytes.clone();
    invalid.extend(group9(&[257]));
    assert_damaged(9, &invalid, b"AAA", "first");
    bytes.extend(group9(&[256, 511, 511, 511, 511, 511, 511, 511]));
    bytes.extend(group9(&[66, 257]));
    assert_eq!(extract(9, &bytes, b"AAABBB").unwrap(), b"AAABBB");
    assert_damaged(9, &group9(&[65, 258]), b"A", "dynamic");
    assert_damaged(9, &[65], &[], "Truncated");
}

#[test]
fn method8_widths_and_saturation_at_nine_bits() {
    for width in 9..=13 {
        let mut payload = vec![width];
        payload.extend(group9(&[65, 257]));
        assert_eq!(extract(8, &payload, b"AAA").unwrap(), b"AAA");
    }
    for width in [0, 8, 14, 255] {
        assert_damaged(8, &[width], b"", "max_bits");
    }
    let mut payload = vec![9];
    payload.extend(group9(&[65; 8]).repeat(33));
    payload.extend(group9(&[511]));
    assert_eq!(extract(8, &payload, &[65; 266]).unwrap(), [65; 266]);
}

fn squeezed(nodes: &[[i16; 2]], bits: &[u8]) -> Vec<u8> {
    let mut payload = (nodes.len() as u16).to_le_bytes().to_vec();
    for child in nodes.iter().flatten() {
        payload.extend(child.to_le_bytes());
    }
    payload.extend(bits);
    payload
}

#[test]
fn huffman_rejects_invalid_trees_even_on_unused_paths() {
    for node in [[0, -257], [1, -257], [-258, -257], [i16::MIN, -1]] {
        assert_damaged(4, &squeezed(&[node], &[255]), &[], "Huffman");
    }
    let cycle = [[1, -1], [2, -257], [-5, 1]];
    assert_damaged(4, &squeezed(&cycle, &[]), &[], "Cycle");
    let unused = [[-257, -1], [1, -1]];
    assert_damaged(4, &squeezed(&unused, &[0]), &[], "Cycle");
    assert_damaged(4, &257u16.to_le_bytes(), &[], "Huffman");
}

#[test]
fn huffman_stops_at_end_symbol_or_exhausted_input() {
    let eof = squeezed(&[[-66, -257]], &[0b0000_0100, 0]);
    assert_eq!(extract(4, &eof, b"AA").unwrap(), b"AA");
    let short = squeezed(&[[-66, 1], [-67, -257]], &[0x80]);
    assert_eq!(extract(4, &short, b"AAAAAAA").unwrap(), b"AAAAAAA");
    let mut tree: Vec<_> = (1..=256).map(|child| [child, -257]).collect();
    tree[255][0] = -256;
    let long = squeezed(&tree, &[0; 32]);
    assert_eq!(extract(4, &long, &[255]).unwrap(), [255]);
}

#[test]
fn short_read_after_open_cannot_validate_a_prefix() {
    let entry = build_sea_entry("SHORT", 3, b"A\x90\x01", b"A");
    let mut archive = SeaArcReader::open(Cursor::new(entry)).unwrap();
    archive.reader.get_mut().truncate(30);
    let error = archive.extract_entry(0).unwrap_err().to_string();
    assert!(error.contains("Truncated"), "{error}");
}
