//! Pure-Rust cryptography & CTF multi-layer encoding toolkit:
//! SHA-256, MD5, AES-128 (ECB/CBC encrypt+decrypt+PKCS#7), Base64, Base32, Hex,
//! URL decode, Quoted-Printable, ROT13, single-byte XOR, and 4-layer auto-decode chains.

use crate::deflate::inflate_gzip;
use crate::MAX_DECOMPRESSED_BYTES;

// ---------------- SHA-256 ----------------
const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

// ---------------- MD5 ----------------
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let j = i * 4;
            m[i] = u32::from_le_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d; d = c; c = b; b = b.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a); b0 = b0.wrapping_add(b); c0 = c0.wrapping_add(c); d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn md5_hex(data: &[u8]) -> String {
    hex_encode(&md5_bytes(data))
}

// ---------------- AES-128 (FIPS 197) ----------------
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [0u8; 176];
    w[..16].copy_from_slice(key);
    for i in 4..44 {
        let mut t = [w[(i - 1) * 4], w[(i - 1) * 4 + 1], w[(i - 1) * 4 + 2], w[(i - 1) * 4 + 3]];
        if i % 4 == 0 {
            t = [SBOX[t[1] as usize] ^ RCON[i / 4 - 1], SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
        }
        for j in 0..4 {
            w[i * 4 + j] = w[(i - 4) * 4 + j] ^ t[j];
        }
    }
    let mut rk = [[0u8; 16]; 11];
    for r in 0..11 {
        rk[r].copy_from_slice(&w[r * 16..(r + 1) * 16]);
    }
    rk
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 { s[i] ^= rk[i]; }
}

pub fn aes128_encrypt_block(block: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    let mut s = *block;
    add_round_key(&mut s, &rk[0]);
    for round in 1..=10 {
        for b in &mut s { *b = SBOX[*b as usize]; }
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ];
        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
                s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
                s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
                s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
            }
        }
        add_round_key(&mut s, &rk[round]);
    }
    s
}

pub fn aes128_decrypt_block(block: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    let mut s = *block;
    add_round_key(&mut s, &rk[10]);
    for round in (0..10).rev() {
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ];
        for b in &mut s { *b = INV_SBOX[*b as usize]; }
        add_round_key(&mut s, &rk[round]);
        if round > 0 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i]     = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
            }
        }
    }
    s
}

pub fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(out.len() + pad, pad as u8);
    out
}

pub fn pkcs7_unpad(data: &[u8]) -> Option<&[u8]> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let pad = *data.last()? as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return None;
    }
    if data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
        Some(&data[..data.len() - pad])
    } else {
        None
    }
}

pub fn aes128_ecb_encrypt(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let padded = pkcs7_pad(data);
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        out.extend_from_slice(&aes128_encrypt_block(&blk, key));
    }
    out
}

pub fn aes128_ecb_decrypt(data: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        out.extend_from_slice(&aes128_decrypt_block(&blk, key));
    }
    if let Some(unp) = pkcs7_unpad(&out) {
        return Some(unp.to_vec());
    }
    // Also tolerate zero-padded plaintext only if tail zeros are small and prefix is printable.
    let trimmed_len = out.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
    if trimmed_len > 0 && out.len() - trimmed_len <= 15 && out[..trimmed_len].iter().all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b)) {
        return Some(out[..trimmed_len].to_vec());
    }
    None
}

pub fn aes128_cbc_decrypt(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        let mut dec = aes128_decrypt_block(&blk, key);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        prev = blk;
        out.extend_from_slice(&dec);
    }
    pkcs7_unpad(&out).map(|s| s.to_vec())
}

fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        let bit = (x[i / 8] >> (7 - (i % 8))) & 1;
        if bit == 1 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | ((v[j - 1] & 1) << 7);
        }
        v[0] >>= 1;
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

fn ghash_update(h: &[u8; 16], state: &mut [u8; 16], data: &[u8]) {
    let mut pos = 0usize;
    while pos < data.len() {
        let mut blk = [0u8; 16];
        let take = (data.len() - pos).min(16);
        blk[..take].copy_from_slice(&data[pos..pos + take]);
        for i in 0..16 {
            state[i] ^= blk[i];
        }
        *state = gf128_mul(state, h);
        pos += take;
    }
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut state = [0u8; 16];
    if !aad.is_empty() {
        ghash_update(h, &mut state, aad);
    }
    if !ct.is_empty() {
        ghash_update(h, &mut state, ct);
    }
    let mut lens = [0u8; 16];
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ct.len() as u64).wrapping_mul(8);
    lens[..8].copy_from_slice(&aad_bits.to_be_bytes());
    lens[8..].copy_from_slice(&ct_bits.to_be_bytes());
    for i in 0..16 {
        state[i] ^= lens[i];
    }
    gf128_mul(&state, h)
}

#[inline]
fn gcm_inc32(ctr: &mut [u8; 16]) {
    let v = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
    ctr[12..16].copy_from_slice(&v.to_be_bytes());
}

/// NIST SP 800-38D AES-128-GCM decryption (supports 12-byte standard IV and non-12-byte IV such as Shiro 1.4.2+ 16-byte IV).
/// Input `ciphertext_and_tag` must end with the 16-byte GCM authentication tag.
pub fn aes128_gcm_decrypt(ciphertext_and_tag: &[u8], key: &[u8; 16], iv: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 || iv.is_empty() {
        return None;
    }
    let ct_len = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..ct_len];
    let tag = &ciphertext_and_tag[ct_len..];

    let h = aes128_encrypt_block(&[0u8; 16], key);
    let j0 = if iv.len() == 12 {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(iv);
        b[15] = 1;
        b
    } else {
        ghash(&h, &[], iv)
    };

    let s = ghash(&h, &[], ct);
    let enc_j0 = aes128_encrypt_block(&j0, key);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (s[i] ^ enc_j0[i]) ^ tag[i];
    }
    if diff != 0 {
        return None;
    }

    let mut out = vec![0u8; ct_len];
    let mut ctr = j0;
    let mut pos = 0usize;
    while pos < ct_len {
        gcm_inc32(&mut ctr);
        let ks = aes128_encrypt_block(&ctr, key);
        let take = (ct_len - pos).min(16);
        for i in 0..take {
            out[pos + i] = ct[pos + i] ^ ks[i];
        }
        pos += take;
    }
    Some(out)
}

// ---------------- Encodings ----------------
pub fn hex_encode(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b':' | b'-'))
        .collect();
    if clean.len() < 2 || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for c in data.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | (c.get(2).copied().unwrap_or(0) as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() < 4 && !input.contains('=') {
        return None;
    }
    if vals.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 { break; }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() >= 3 { out.push((chunk[1] << 4) | (chunk[2] >> 2)); }
        if chunk.len() >= 4 { out.push((chunk[2] << 6) | chunk[3]); }
    }
    Some(out)
}

pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut bits = 0u64;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => b - b'2' + 26,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        bits = (bits << 5) | (val as u64);
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((bits >> nbits) & 0xff) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn quoted_printable_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub fn rot13(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='z' => ((((c as u8 - b'a') + 13) % 26) + b'a') as char,
            'A'..='Z' => ((((c as u8 - b'A') + 13) % 26) + b'A') as char,
            other => other,
        })
        .collect()
}

pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let ok = data
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    ok as f64 / data.len() as f64
}

pub fn has_flag_prefix(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "flag{", "ctf{", "dasctf{", "nssctf{", "iscc{", "picoctf{",
        "htb{", "sctf{", "qwb{", "xctf{", "hgame{", "actf{",
    ];
    PREFIXES.iter().any(|p| low.contains(p))
}

pub fn try_single_byte_xor(data: &[u8]) -> Option<(u8, String)> {
    if data.len() < 6 || data.len() > 4096 {
        return None;
    }
    let mut best: Option<(i32, u8, String)> = None;
    for key in 1u8..=255u8 {
        let mut ok = true;
        let mut score = 0i32;
        let mut buf = Vec::with_capacity(data.len());
        for &b in data {
            let x = b ^ key;
            if !((0x20..=0x7e).contains(&x) || matches!(x, b'\r' | b'\n' | b'\t')) {
                ok = false;
                break;
            }
            if x.is_ascii_alphanumeric() || matches!(x, b'{' | b'}' | b'_' | b'-' | b' ') {
                score += 2;
            } else {
                score -= 1;
            }
            buf.push(x);
        }
        if !ok {
            continue;
        }
        let s = String::from_utf8_lossy(&buf).to_string();
        if has_flag_prefix(&s) {
            score += 1000;
        }
        if best.as_ref().is_none_or(|(bs, _, _)| score > *bs) {
            best = Some((score, key, s));
        }
    }
    best.and_then(|(score, k, s)| {
        if score >= 1000 || (score as f64 / data.len() as f64) >= 1.75 {
            Some((k, s))
        } else {
            None
        }
    })
}

#[derive(Debug, Clone)]
pub struct DecodeChainHit {
    pub chain: Vec<String>,
    pub decoded: String,
    pub flag_hit: bool,
}

/// Attempts up to 4 layers of URL / Base64 / Base32 / Hex / Gzip / ROT13 / Reverse / Single-byte XOR.
pub fn auto_decode_chain(input: &str, max_depth: usize) -> Option<DecodeChainHit> {
    let trimmed = input.trim();
    if trimmed.len() < 4 || trimmed.len() > 8192 {
        return None;
    }
    let mut best: Option<DecodeChainHit> = None;
    dfs_decode(trimmed, max_depth.min(4), &mut Vec::new(), &mut best, false);
    best
}

fn consider(chain: &[String], text: &str, best: &mut Option<DecodeChainHit>) {
    if chain.is_empty() || text.is_empty() {
        return;
    }
    let flag_hit = has_flag_prefix(text);
    let ratio = printable_ratio(text.as_bytes());
    if !flag_hit && ratio < 0.95 {
        return;
    }
    let better = match best {
        None => true,
        Some(b) => (flag_hit && !b.flag_hit) || (flag_hit == b.flag_hit && chain.len() > b.chain.len()),
    };
    if better {
        *best = Some(DecodeChainHit {
            chain: chain.to_vec(),
            decoded: text.to_string(),
            flag_hit,
        });
    }
}

fn dfs_decode(
    cur: &str,
    rem: usize,
    chain: &mut Vec<String>,
    best: &mut Option<DecodeChainHit>,
    had_non_trivial: bool,
) {
    if rem == 0 {
        return;
    }
    if best.as_ref().is_some_and(|b| b.flag_hit && b.chain.len() <= 2) && chain.len() >= 2 {
        return;
    }

    // 1. URL decode
    if cur.contains('%') {
        let u = url_decode(cur);
        if u != cur && !u.is_empty() {
            chain.push("url".to_string());
            if has_flag_prefix(&u) { consider(chain, &u, best); }
            dfs_decode(&u, rem - 1, chain, best, true);
            chain.pop();
        }
    }

    // 2. Hex decode
    if cur.len() >= 8 && cur.len() % 2 == 0 && cur.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Some(bytes) = hex_decode(cur) {
            if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
                if let Ok(gz) = inflate_gzip(&bytes, MAX_DECOMPRESSED_BYTES.min(65536)) {
                    if let Ok(s) = String::from_utf8(gz) {
                        chain.push("hex".to_string());
                        chain.push("gzip".to_string());
                        consider(chain, &s, best);
                        dfs_decode(&s, rem.saturating_sub(2), chain, best, true);
                        chain.pop();
                        chain.pop();
                    }
                }
            } else if printable_ratio(&bytes) >= 0.9 {
                let s = String::from_utf8_lossy(&bytes).to_string();
                chain.push("hex".to_string());
                consider(chain, &s, best);
                dfs_decode(&s, rem - 1, chain, best, true);
                chain.pop();
            } else if let Some((xk, xs)) = try_single_byte_xor(&bytes) {
                chain.push("hex".to_string());
                chain.push(format!("xor:0x{:02x}", xk));
                consider(chain, &xs, best);
                chain.pop();
                chain.pop();
            }
        }
    }

    // 3. Base64 decode
    if cur.len() >= 8 && cur.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')) {
        if let Some(bytes) = base64_decode(cur) {
            if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
                if let Ok(gz) = inflate_gzip(&bytes, MAX_DECOMPRESSED_BYTES.min(65536)) {
                    if let Ok(s) = String::from_utf8(gz) {
                        chain.push("base64".to_string());
                        chain.push("gzip".to_string());
                        consider(chain, &s, best);
                        dfs_decode(&s, rem.saturating_sub(2), chain, best, true);
                        chain.pop();
                        chain.pop();
                    }
                }
            } else if printable_ratio(&bytes) >= 0.9 {
                let s = String::from_utf8_lossy(&bytes).to_string();
                if s != cur {
                    chain.push("base64".to_string());
                    consider(chain, &s, best);
                    dfs_decode(&s, rem - 1, chain, best, true);
                    chain.pop();
                }
            } else if let Some((xk, xs)) = try_single_byte_xor(&bytes) {
                chain.push("base64".to_string());
                chain.push(format!("xor:0x{:02x}", xk));
                consider(chain, &xs, best);
                chain.pop();
                chain.pop();
            }
        }
    }

    // 4. Base32 decode
    if cur.len() >= 8 && cur.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=') {
        if let Some(bytes) = base32_decode(cur) {
            if printable_ratio(&bytes) >= 0.9 {
                let s = String::from_utf8_lossy(&bytes).to_string();
                if s != cur {
                    chain.push("base32".to_string());
                    consider(chain, &s, best);
                    dfs_decode(&s, rem - 1, chain, best, true);
                    chain.pop();
                }
            }
        }
    }

    // 5. ROT13 (only check if it directly reveals a flag prefix to avoid noise)
    let r = rot13(cur);
    if r != cur && has_flag_prefix(&r) {
        chain.push("rot13".to_string());
        consider(chain, &r, best);
        chain.pop();
    }

    // 6. Reverse (only check if it directly reveals a flag prefix)
    if cur.is_ascii() {
        let rev: String = cur.chars().rev().collect();
        if rev != cur && has_flag_prefix(&rev) {
            chain.push("reverse".to_string());
            consider(chain, &rev, best);
            chain.pop();
        }
    }

    // 7. Single-byte XOR on raw ASCII-decoded string only after a non-trivial step
    if had_non_trivial && !has_flag_prefix(cur) && cur.len() <= 256 {
        if let Some((xk, xs)) = try_single_byte_xor(cur.as_bytes()) {
            if has_flag_prefix(&xs) {
                chain.push(format!("xor:0x{:02x}", xk));
                consider(chain, &xs, best);
                chain.pop();
            }
        }
    }
}
