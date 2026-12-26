pub(super) const ESC: u8 = 0x1b;
pub(super) const CAP: u8 = 0x1c;
pub(super) const RUN: u8 = 0x1d;

#[cfg(feature = "fot-encode")]
pub(super) fn fold(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 16);
    while let Some((&b, rest)) = input.split_first() {
        let space = b == b' ' && rest.first().is_some_and(u8::is_ascii_uppercase);
        if !space && !b.is_ascii_uppercase() {
            if (ESC..=RUN).contains(&b) {
                out.push(ESC);
            }
            out.push(b);
            input = rest;
            continue;
        }
        if space {
            input = rest;
        }
        let len = input
            .iter()
            .take(127)
            .take_while(|b| b.is_ascii_uppercase())
            .count();
        if len == 1 {
            out.push(CAP);
        } else {
            out.extend([RUN, len as u8]);
        }
        if space {
            out.push(b' ');
        }
        out.extend(input[..len].iter().map(u8::to_ascii_lowercase));
        input = &input[len..];
    }
    out
}
