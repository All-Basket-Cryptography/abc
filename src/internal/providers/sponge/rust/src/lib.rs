#![no_std]
#![forbid(unsafe_code)]

//! Byte-aligned sponge compositions for SP 800-185, RFC 9861, and SP 800-232.

use abc_keccak_p1600::{keccak_p1600, keccak_p1600_12};
use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLength,
    InvalidBlockSize,
    InvalidDomain,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid sponge input or output length",
            Self::InvalidBlockSize => "block size must be positive",
            Self::InvalidDomain => "domain must be in 1 through 127",
        })
    }
}

impl core::error::Error for Error {}

struct Sponge {
    state: [u64; 25],
    block: [u8; 168],
    rate: usize,
    used: usize,
    reduced: bool,
}

impl Sponge {
    fn new(strength: usize, reduced: bool) -> Self {
        Self {
            state: [0; 25],
            block: [0; 168],
            rate: 200 - strength / 4,
            used: 0,
            reduced,
        }
    }

    fn permute(&mut self) {
        if self.reduced {
            keccak_p1600_12(&mut self.state);
        } else {
            keccak_p1600(&mut self.state);
        }
    }

    fn xor_block(state: &mut [u64; 25], bytes: &[u8]) {
        for (word, lane) in state.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word ^= u64::from_le_bytes(*lane);
        }
    }

    fn write(&mut self, mut input: &[u8]) {
        if self.used != 0 {
            let take = input.len().min(self.rate - self.used);
            self.block[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            if self.used < self.rate {
                return;
            }
            Self::xor_block(&mut self.state, &self.block[..self.rate]);
            self.permute();
            input = &input[take..];
        }
        while input.len() >= self.rate {
            Self::xor_block(&mut self.state, &input[..self.rate]);
            self.permute();
            input = &input[self.rate..];
        }
        self.block[..input.len()].copy_from_slice(input);
        self.used = input.len();
    }

    fn finish(mut self, domain: u8, output: &mut [u8]) {
        self.block[self.used..self.rate].fill(0);
        self.block[self.used] = domain;
        self.block[self.rate - 1] |= 0x80;
        Self::xor_block(&mut self.state, &self.block[..self.rate]);
        self.permute();
        let mut blocks = output.chunks_mut(self.rate).peekable();
        while let Some(block) = blocks.next() {
            for (chunk, word) in block.chunks_mut(8).zip(self.state) {
                chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
            }
            if blocks.peek().is_some() {
                self.permute();
            }
        }
    }

    fn left(&mut self, value: u64) {
        let width = integer_width(value).max(1);
        let mut bytes = [0; 9];
        bytes[1..].copy_from_slice(&value.to_be_bytes());
        bytes[8 - width] = width as u8;
        self.write(&bytes[8 - width..]);
    }

    fn right(&mut self, value: u64) {
        let (bytes, width) = right_bytes(value, false);
        self.write(&bytes[8 - width..]);
    }

    fn encode_string(&mut self, value: &[u8]) {
        self.left(bit_length(value));
        self.write(value);
    }

    fn align(&mut self) {
        if self.used != 0 {
            self.write(&[0; 168][..self.rate - self.used]);
        }
    }

    fn custom(&mut self, name: &[u8], custom: &[u8]) {
        self.left(self.rate as u64);
        self.encode_string(name);
        self.encode_string(custom);
        self.align();
    }

    fn length_suffix(&mut self, output: &[u8], xof: bool) {
        self.right(if xof { 0 } else { bit_length(output) });
    }

    fn write_parts(&mut self, parts: &mut [&[u8]; 3], mut limit: usize) {
        for part in parts {
            let take = part.len().min(limit);
            self.write(&part[..take]);
            *part = &part[take..];
            limit -= take;
            if limit == 0 {
                break;
            }
        }
    }
}

fn integer_width(value: u64) -> usize {
    ((64 - value.leading_zeros()) as usize).div_ceil(8)
}

fn right_bytes(value: u64, kt: bool) -> ([u8; 9], usize) {
    let width = integer_width(value).max(usize::from(!kt));
    let mut bytes = [0; 9];
    bytes[..8].copy_from_slice(&value.to_be_bytes());
    bytes[8] = width as u8;
    (bytes, width)
}

fn fits_bits(value: &[u8]) -> bool {
    value.len() as u64 <= u64::MAX / 8
}
fn bit_length(value: &[u8]) -> u64 {
    value.len() as u64 * 8
}

pub fn cshake(
    strength: usize,
    message: &[u8],
    name: &[u8],
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if !fits_bits(name) || !fits_bits(custom) {
        return Err(Error::InvalidLength);
    }
    let mut node = Sponge::new(strength, false);
    let domain = if name.is_empty() && custom.is_empty() {
        0x1f
    } else {
        node.custom(name, custom);
        0x04
    };
    node.write(message);
    node.finish(domain, output);
    Ok(())
}

pub fn kmac(
    strength: usize,
    xof: bool,
    key: &[u8],
    message: &[u8],
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if !fits_bits(key) || !fits_bits(custom) || !xof && !fits_bits(output) {
        return Err(Error::InvalidLength);
    }
    let mut node = Sponge::new(strength, false);
    node.custom(b"KMAC", custom);
    node.left(node.rate as u64);
    node.encode_string(key);
    node.align();
    node.write(message);
    node.length_suffix(output, xof);
    node.finish(0x04, output);
    Ok(())
}

pub fn tuple_hash(
    strength: usize,
    xof: bool,
    tuple: &[&[u8]],
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if !fits_bits(custom) || !xof && !fits_bits(output) || !tuple.iter().all(|s| fits_bits(s)) {
        return Err(Error::InvalidLength);
    }
    let mut node = Sponge::new(strength, false);
    node.custom(b"TupleHash", custom);
    for item in tuple {
        node.encode_string(item);
    }
    node.length_suffix(output, xof);
    node.finish(0x04, output);
    Ok(())
}

pub fn parallel_hash(
    strength: usize,
    xof: bool,
    message: &[u8],
    block_size: usize,
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if block_size == 0 {
        return Err(Error::InvalidBlockSize);
    }
    if !fits_bits(custom) || !xof && !fits_bits(output) {
        return Err(Error::InvalidLength);
    }
    let mut root = Sponge::new(strength, false);
    root.custom(b"ParallelHash", custom);
    root.left(block_size as u64);
    let mut cv = [0; 64];
    let cv = &mut cv[..strength / 4];
    for chunk in message.chunks(block_size) {
        let mut leaf = Sponge::new(strength, false);
        leaf.write(chunk);
        leaf.finish(0x1f, cv);
        root.write(cv);
    }
    root.right(message.len().div_ceil(block_size) as u64);
    root.length_suffix(output, xof);
    root.finish(0x04, output);
    Ok(())
}

pub fn turbo_shake(
    strength: usize,
    message: &[u8],
    domain: u8,
    output: &mut [u8],
) -> Result<(), Error> {
    if !(1..=0x7f).contains(&domain) {
        return Err(Error::InvalidDomain);
    }
    if output.is_empty() {
        return Err(Error::InvalidLength);
    }
    let mut node = Sponge::new(strength, true);
    node.write(message);
    node.finish(domain, output);
    Ok(())
}

pub fn kt(strength: usize, message: &[u8], custom: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if output.is_empty() {
        return Err(Error::InvalidLength);
    }
    const CHUNK: usize = 8192;
    let (encoded, width) = right_bytes(custom.len() as u64, true);
    let mut parts = [message, custom, &encoded[8 - width..]];
    let mut root = Sponge::new(strength, true);
    root.write_parts(&mut parts, CHUNK);
    if parts.iter().all(|part| part.is_empty()) {
        root.finish(0x07, output);
        return Ok(());
    }
    root.write(&[3, 0, 0, 0, 0, 0, 0, 0]);
    let mut count = 0;
    let mut cv = [0; 64];
    let cv = &mut cv[..strength / 4];
    while parts.iter().any(|part| !part.is_empty()) {
        let mut leaf = Sponge::new(strength, true);
        leaf.write_parts(&mut parts, CHUNK);
        leaf.finish(0x0b, cv);
        root.write(cv);
        count += 1;
    }
    let (encoded, width) = right_bytes(count, true);
    root.write(&encoded[8 - width..]);
    root.write(&[0xff, 0xff]);
    root.finish(0x06, output);
    Ok(())
}

fn ascon_permute(state: &mut [u64; 5]) {
    let [mut x0, mut x1, mut x2, mut x3, mut x4] = *state;
    for round in 0..12 {
        x2 ^= 0xf0 - 0x0f * round;
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;
        let mut t0 = x0 ^ (!x1 & x2);
        let mut t1 = x1 ^ (!x2 & x3);
        let mut t2 = x2 ^ (!x3 & x4);
        let mut t3 = x3 ^ (!x4 & x0);
        let t4 = x4 ^ (!x0 & x1);
        t1 ^= t0;
        t0 ^= t4;
        t3 ^= t2;
        t2 = !t2;
        x0 = t0 ^ t0.rotate_right(19) ^ t0.rotate_right(28);
        x1 = t1 ^ t1.rotate_right(61) ^ t1.rotate_right(39);
        x2 = t2 ^ t2.rotate_right(1) ^ t2.rotate_right(6);
        x3 = t3 ^ t3.rotate_right(10) ^ t3.rotate_right(17);
        x4 = t4 ^ t4.rotate_right(7) ^ t4.rotate_right(41);
    }
    *state = [x0, x1, x2, x3, x4];
}

fn ascon(mut state: [u64; 5], message: &[u8], output: &mut [u8]) {
    let (blocks, tail) = message.as_chunks::<8>();
    for block in blocks {
        state[0] ^= u64::from_le_bytes(*block);
        ascon_permute(&mut state);
    }
    let mut pad = [0; 8];
    pad[..tail.len()].copy_from_slice(tail);
    pad[tail.len()] = 1;
    state[0] ^= u64::from_le_bytes(pad);
    ascon_permute(&mut state);
    let mut blocks = output.chunks_mut(8).peekable();
    while let Some(block) = blocks.next() {
        block.copy_from_slice(&state[0].to_le_bytes()[..block.len()]);
        if blocks.peek().is_some() {
            ascon_permute(&mut state);
        }
    }
}

pub fn ascon_hash(message: &[u8]) -> [u8; 32] {
    // SP 800-232 Table 12 gives the state after initialization.
    const INITIAL: [u64; 5] = [
        0x9b1e_5494_e934_d681,
        0x4bc3_a01e_3337_51d2,
        0xae65_396c_6b34_b81a,
        0x3c7f_d4a4_d56a_4db3,
        0x1a5c_4649_06c5_976d,
    ];
    let mut output = [0; 32];
    ascon(INITIAL, message, &mut output);
    output
}

pub fn ascon_xof(message: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if output.is_empty() {
        return Err(Error::InvalidLength);
    }
    const INITIAL: [u64; 5] = [
        0xda82_ce76_8d94_47eb,
        0xcc7c_e6c7_5f1e_f969,
        0xe750_8fd7_8008_5631,
        0x0ee0_ea53_416b_58cc,
        0xe054_7524_db6f_0bde,
    ];
    ascon(INITIAL, message, output);
    Ok(())
}
