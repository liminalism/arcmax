use aes::cipher::{Block, BlockEncrypt, KeyInit};
use aes::Aes256;

const MODULUS: u128 = (1 << 127) - 1;
const PRIME: u128 = (1 << 64) - 257;

pub(in crate::srep) struct VHash {
    nh: [u64; 514],
    poly: [u128; 2],
    last: [[u64; 2]; 2],
}

fn join(a: u64, b: u64) -> u128 {
    (u128::from(a) << 64) | u128::from(b)
}

fn reduce(n: u128) -> u128 {
    let folded = (n & MODULUS) + (n >> 127);
    if folded >= MODULUS {
        folded - MODULUS
    } else {
        folded
    }
}

fn update(state: u128, factor: u128, nh: u128) -> u128 {
    let (a, b) = (state >> 64, state & u64::MAX as u128);
    let (c, d) = (factor >> 64, factor & u64::MAX as u128);
    let middle = a * d + b * c;
    let cross = reduce(middle << 64) + (middle >> 64) * 2;
    let folded = reduce(reduce(b * d) + reduce(cross));
    reduce(folded + 2 * a * c + (nh & (MODULUS >> 1)))
}

impl VHash {
    pub fn new(seed: &[u8; 32]) -> Self {
        let aes = Aes256::new(seed.into());
        let pair = |tag, n| {
            let mut block = Block::<Aes256>::default();
            block[0] = tag;
            block[15] = n;
            aes.encrypt_block(&mut block);
            [
                u64::from_be_bytes(block[..8].try_into().unwrap()),
                u64::from_be_bytes(block[8..].try_into().unwrap()),
            ]
        };
        let mut nh = [0; 514];
        for (i, dst) in nh.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            *dst = pair(0x80, i as u8);
        }
        let poly = [0, 1].map(|i| {
            let [a, b] = pair(0xc0, i);
            let mask = 0x1fffffff1fffffff;
            join(a & mask, b & mask)
        });
        let mut last = [[0; 2]; 2];
        let mut n = 0u8;
        for key in &mut last {
            loop {
                let candidate = pair(0xe0, n);
                n = n.wrapping_add(1);
                if candidate.iter().all(|&x| u128::from(x) < PRIME) {
                    *key = candidate;
                    break;
                }
            }
        }
        Self { nh, poly, last }
    }

    fn accumulate(&self, piece: &[u8]) -> [u128; 2] {
        let mut sums = [0u128; 2];
        for (i, bytes) in piece.chunks(16).enumerate() {
            let mut full = [0; 16];
            full[..bytes.len()].copy_from_slice(bytes);
            let x = u64::from_le_bytes(full[..8].try_into().unwrap());
            let y = u64::from_le_bytes(full[8..].try_into().unwrap());
            for (t, sum) in sums.iter_mut().enumerate() {
                let k = (i + t) * 2;
                let a = x.wrapping_add(self.nh[k]);
                let b = y.wrapping_add(self.nh[k + 1]);
                *sum = sum.wrapping_add(u128::from(a) * u128::from(b));
            }
        }
        sums
    }

    pub fn hash(&self, bytes: &[u8]) -> [u8; 16] {
        let mut state = if bytes.is_empty() { self.poly } else { [1; 2] };
        for piece in bytes.chunks(4096) {
            let sums = self.accumulate(piece);
            for i in 0..2 {
                state[i] = update(state[i], self.poly[i], sums[i]);
            }
        }
        let mut digest = [0; 16];
        for (i, dst) in digest.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let y = reduce(state[i] + (((bytes.len() % 4096) as u128) << 67));
            let divisor = (1u128 << 64) - (1u128 << 32);
            let [a, b] = self.last[i];
            let left = (y / divisor + u128::from(a)) % PRIME;
            let right = (y % divisor + u128::from(b)) % PRIME;
            *dst = ((left * right % PRIME) as u64).to_le_bytes();
        }
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_values() {
        let key = VHash::new(&std::array::from_fn(|i| i as u8));
        let data: Vec<_> = (0..20000).map(|i| (7 * i + (i >> 8)) as u8).collect();
        for (len, a, b) in [
            (0, 0xae1741feae48ca2eu64, 0xe38dfebd9d76f220u64),
            (1, 0xdbdb9fc1c993e103, 0x8ba936b9cd3cbdab),
            (17, 0x1cf458b846b2059b, 0x6aa3238dcb9d5d85),
            (4096, 0x4411b72406e99fb8, 0x94ef45d9baa4065e),
            (5000, 0xe414cc3a2d814269, 0xd2b41687a0360d9d),
            (20000, 0xd9c4ba7a26e720ee, 0x5c44d607218cd760),
        ] {
            assert_eq!(
                key.hash(&data[..len]).as_slice(),
                [a.to_le_bytes(), b.to_le_bytes()].concat()
            );
        }
    }
}
