const DECAY: [u32; 12] = [114688, 7272, 4240, 2364, 1263, 649, 320, 153, 70, 31, 14, 8];

pub(super) struct Ranking<const MTF: bool> {
    symbols: [u8; 256],
    positions: [u8; 256],
    weights: [u32; 256],
    recent: [u8; 2048],
    runs: usize,
}

impl<const MTF: bool> Ranking<MTF> {
    pub(super) fn new() -> Self {
        let symbols = std::array::from_fn(|i| i as u8);
        Self {
            symbols,
            positions: symbols,
            weights: [0; 256],
            recent: [0; 2048],
            runs: 0,
        }
    }

    #[inline]
    pub(super) fn rank(&self, symbol: u8) -> u8 {
        let index = if MTF {
            self.symbols.iter().position(|&b| b == symbol).unwrap() as u8
        } else {
            self.positions[symbol as usize]
        };
        index.wrapping_sub(1)
    }

    #[inline]
    pub(super) fn use_rank(&mut self, rank: u8) -> u8 {
        let pos = rank.wrapping_add(1) as usize;
        let symbol = self.symbols[pos];
        if MTF {
            self.symbols.copy_within(..pos, 1);
            self.symbols[0] = symbol;
        } else {
            self.promote(symbol, pos);
            self.decay(symbol);
        }
        symbol
    }

    #[inline]
    fn promote(&mut self, symbol: u8, pos: usize) {
        self.weights[symbol as usize] += 131072;
        for i in (1..=pos).rev() {
            let shifted = self.symbols[i - 1];
            self.symbols[i] = shifted;
            self.positions[shifted as usize] = i as u8;
        }
        self.symbols[0] = symbol;
        self.positions[symbol as usize] = 0;
    }

    #[inline]
    fn decay(&mut self, symbol: u8) {
        for (power, amount) in DECAY.into_iter().enumerate() {
            let distance = 1 << power;
            if self.runs < distance {
                break;
            }
            let old = self.recent[(self.runs - distance) & 2047];
            let weight = self.weights[old as usize] - amount;
            self.weights[old as usize] = weight;
            if old == symbol {
                continue;
            }
            let mut index = self.positions[old as usize] as usize;
            while index < 255 {
                let next = self.symbols[index + 1];
                if self.weights[next as usize] <= weight {
                    break;
                }
                self.positions[next as usize] = index as u8;
                self.symbols[index] = next;
                index += 1;
            }
            self.positions[old as usize] = index as u8;
            self.symbols[index] = old;
        }
        self.recent[self.runs & 2047] = symbol;
        self.runs += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_weight_history_matches_direct_list() {
        let mut list: Vec<_> = (0..=255u8).collect();
        let mut weights = [0u32; 256];
        let mut past = Vec::new();
        let mut ranking = Ranking::<false>::new();
        for i in 0..8192usize {
            let byte = ((i * i + (i >> 4)) % 251) as u8;
            let pos = list.iter().position(|&b| b == byte).unwrap();
            assert_eq!(ranking.rank(byte), (pos as u8).wrapping_sub(1));
            assert_eq!(ranking.use_rank(ranking.rank(byte)), byte);
            list[..=pos].rotate_right(1);
            weights[byte as usize] += 131072;
            for (power, amount) in DECAY.iter().enumerate() {
                let Some(t) = i.checked_sub(1 << power) else {
                    break;
                };
                let b = past[t];
                weights[b as usize] -= amount;
                if b == byte {
                    continue;
                }
                let j = list.iter().position(|&x| x == b).unwrap();
                let shift = list[j + 1..]
                    .iter()
                    .take_while(|&&x| weights[x as usize] > weights[b as usize])
                    .count();
                list[j..=j + shift].rotate_left(1);
            }
            past.push(byte);
            assert_eq!(list, ranking.symbols);
        }
    }
}
