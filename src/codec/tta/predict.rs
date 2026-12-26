fn fixed<const ENCODE: bool, const SHIFT: u32>(samples: &mut [i32]) {
    let mut previous = 0i32;
    for value in samples {
        let prediction = if SHIFT == 0 {
            previous
        } else {
            ((i64::from(previous) * ((1 << SHIFT) - 1)) >> SHIFT) as i32
        };
        let input = *value;
        *value = if ENCODE {
            input.wrapping_sub(prediction)
        } else {
            input.wrapping_add(prediction)
        };
        previous = if ENCODE { input } else { *value };
    }
}

fn stage<const ENCODE: bool, const D: bool, const N: usize, const SHIFT: u32>(samples: &mut [i32]) {
    let mut history = [0i32; N];
    let mut weights = [0i32; N];
    for (time, value) in samples.iter_mut().enumerate() {
        let mut sum = 1i32 << (SHIFT - 1);
        for i in 0..N {
            sum = sum.wrapping_add(weights[i].wrapping_mul(history[i]));
        }
        let prediction = sum >> SHIFT;
        let (input, residual) = if ENCODE {
            (*value, value.wrapping_sub(prediction))
        } else {
            (value.wrapping_add(prediction), *value)
        };
        *value = if ENCODE { residual } else { input };

        let mut steps = [residual.signum(); N];
        steps[0] *= 4;
        steps[1] *= 2;
        steps[2] *= 2;
        if time + 3 < N {
            let active = if time == 0 { 0 } else { time + 3 };
            steps[active..].fill(0);
        }
        for i in 0..N {
            let mask = history[i] >> 31;
            weights[i] = weights[i].wrapping_add((mask ^ steps[i]) - mask);
        }
        history.copy_within(..N - 1, 1);
        history[0] = input;
        if D {
            history[1] = history[0].wrapping_sub(history[1]);
            history[2] = history[1].wrapping_sub(history[2]);
            history[3] = history[2].wrapping_sub(history[3]);
        }
    }
}

type Pass = fn(&mut [i32]);

pub(super) fn transform<const ENCODE: bool>(values: &mut [i32], width: usize, level: u8) {
    let passes: &[Pass] = match (width, level) {
        (1, 1) => &[fixed::<ENCODE, 4>, stage::<ENCODE, true, 8, 10>],
        (1, 2) => &[
            fixed::<ENCODE, 4>,
            stage::<ENCODE, true, 8, 10>,
            stage::<ENCODE, false, 16, 10>,
        ],
        (1, 3) => &[
            fixed::<ENCODE, 4>,
            stage::<ENCODE, true, 8, 10>,
            stage::<ENCODE, false, 32, 11>,
        ],
        (2, 1) => &[fixed::<ENCODE, 5>, stage::<ENCODE, true, 8, 9>],
        (2, 2) => &[
            fixed::<ENCODE, 5>,
            stage::<ENCODE, true, 8, 11>,
            stage::<ENCODE, false, 16, 9>,
        ],
        (2, 3) => &[
            fixed::<ENCODE, 5>,
            stage::<ENCODE, true, 8, 11>,
            stage::<ENCODE, false, 32, 11>,
            stage::<ENCODE, false, 16, 9>,
        ],
        (3, 1) => &[fixed::<ENCODE, 5>, stage::<ENCODE, true, 8, 10>],
        (3, 2) => &[
            fixed::<ENCODE, 5>,
            stage::<ENCODE, true, 8, 10>,
            stage::<ENCODE, false, 16, 10>,
        ],
        (3, 3) => &[
            fixed::<ENCODE, 5>,
            stage::<ENCODE, true, 8, 10>,
            stage::<ENCODE, false, 32, 11>,
            stage::<ENCODE, false, 16, 10>,
        ],
        (4, 1) => &[fixed::<ENCODE, 0>, stage::<ENCODE, false, 8, 12>],
        (4, 2) => &[fixed::<ENCODE, 0>, stage::<ENCODE, false, 16, 12>],
        (4, 3) => &[fixed::<ENCODE, 0>, stage::<ENCODE, false, 32, 12>],
        _ => unreachable!(),
    };
    if ENCODE {
        for pass in passes {
            pass(values);
        }
    } else {
        for pass in passes.iter().rev() {
            pass(values);
        }
    }
}
