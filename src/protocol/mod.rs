//! Registry/1 wire protocol constants, frame codec, and deterministic hashing.
pub mod json;

use json::J;

pub const MAX_FRAME: usize = 256 * 1024;
pub const MAX_TAGS: usize = 65536;

// Registry/1 wire opcodes.
pub const OP_HELLO: u8 = 1;
pub const OP_REGISTER: u8 = 2;
pub const OP_UNREGISTER: u8 = 3;
pub const OP_REGISTER_LAUNCHER: u8 = 4;
pub const OP_GET: u8 = 5;
pub const OP_HEALTH: u8 = 6;
pub const OP_BY_PROCESS: u8 = 7;
pub const OP_LIST: u8 = 8;
pub const OP_COUNTS: u8 = 9;
pub const OP_SUBSCRIBE: u8 = 10;
pub const OP_UNSUBSCRIBE: u8 = 11;

// Registry/1 wire refusal codes.
pub const ERR_VERSION: u16 = 1;
pub const ERR_UNSUPPORTED: u16 = 2;
pub const ERR_MALFORMED: u16 = 3;
pub const ERR_TOO_LARGE: u16 = 4;
pub const ERR_DEADLINE: u16 = 5;
pub const ERR_CAPACITY: u16 = 7;
pub const ERR_CONFLICT: u16 = 12;
pub const ERR_RETRY_WINDOW_EXPIRED: u16 = 13;
pub const ERR_OP_ID_MISMATCH: u16 = 14;
pub const ERR_IO_FAILED_UNCERTAIN: u16 = 16;
pub const ERR_PENDING_TIMEOUT_UNCERTAIN: u16 = 17;
pub const ERR_DEDUP_FULL: u16 = 18;
pub const ERR_NOT_REGISTERED: u16 = 1001;
pub const ERR_PROCESS_UNKNOWN: u16 = 1002;
pub const ERR_UNAVAILABLE: u16 = 1003;
pub const ERR_INCOMPLETE: u16 = 1004;

/// Deterministic FIPS 180-4 SHA-256 hex digest (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

pub fn frame(op: u8, id: u64, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    b.extend(1u16.to_le_bytes());
    b.extend(0u16.to_le_bytes());
    b.push(op);
    b.extend(id.to_le_bytes());
    b.extend(payload);
    let mut out = (b.len() as u32).to_le_bytes().to_vec();
    out.extend(b);
    out
}

pub fn reply(op: u8, id: u64, code: u16, payload: &J) -> Vec<u8> {
    let mut p = code.to_le_bytes().to_vec();
    p.extend(payload.encode().as_bytes());
    frame(op | 128, id, &p)
}
