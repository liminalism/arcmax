use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub fn wiki(training: bool) -> Vec<u8> {
    let mut file = File::open(std::env::var_os("FOT_ENWIK8").expect("set FOT_ENWIK8")).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 100_000_000);
    if !training {
        file.seek(SeekFrom::Start(90_000_000)).unwrap();
    }
    let mut buf = vec![0; if training { 80_000_000 } else { 10_000_000 }];
    file.read_exact(&mut buf).unwrap();
    buf
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let path = entry.path();
        if ty.is_dir() {
            collect(&path, files);
        } else if ty.is_file()
            && matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("rs" | "c" | "h" | "py" | "js" | "toml" | "json" | "md")
            )
        {
            files.push(path);
        }
    }
}

pub fn training_crate(name: &str) -> bool {
    blake3::hash(name.as_bytes()).as_bytes()[0] & 1 == 0
}

pub fn registry() -> PathBuf {
    PathBuf::from(
        std::env::var_os("FOT_REGISTRY")
            .expect("set FOT_REGISTRY to the crates.io index directory under registry/src"),
    )
}

pub fn files(name: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    collect(&registry().join(name), &mut paths);
    paths.sort();
    paths
}
pub fn crates(training: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut ends = vec![0];
    for name in include_str!("crates.txt")
        .lines()
        .filter(|n| training_crate(n) == training)
    {
        let paths = files(name);
        let size: u64 = paths.iter().map(|p| p.metadata().unwrap().len()).sum();
        let mut remaining = size.min(if training { 100_000 } else { 12_000 });
        let mut skip = (size - remaining) / 2;
        for path in paths {
            if remaining == 0 {
                break;
            }
            let len = path.metadata().unwrap().len();
            if skip >= len {
                skip -= len;
                continue;
            }
            let mut f = File::open(path).unwrap();
            f.seek(SeekFrom::Start(skip)).unwrap();
            skip = 0;
            remaining -= f.take(remaining).read_to_end(&mut buf).unwrap() as u64;
        }
        ends.push(buf.len());
    }
    if !training {
        assert!(buf.len() >= 10_000_000);
        let mut sample = Vec::with_capacity(10_000_000);
        for pair in ends.windows(2) {
            let end = (pair[1] as u64 * 10_000_000 / buf.len() as u64) as usize;
            let len = end - sample.len();
            sample.extend_from_slice(&buf[pair[0]..pair[0] + len]);
        }
        return sample;
    }
    buf
}
